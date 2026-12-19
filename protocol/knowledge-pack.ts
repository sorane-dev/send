// SPDX-License-Identifier: MIT OR Apache-2.0
// Sorane Knowledge Pack v1 client: verified fetch, SHA-256 integrity checks,
// local BM25F + exact/substring hybrid search, and untrusted RAG prompt serialization.

export const DEFAULT_GOVBOT_PACK_MANIFEST_URL = 'https://faq.sorane.dev/packs/govbot-ja/manifest.json';
export const MAX_PACK_FILE_BYTES = 16 * 1024 * 1024;
export const KNOWLEDGE_PACK_SCHEMA_VERSION = 1;

const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const TEL_NUMBER_RE = /^[+#0-9-]+$/;

export interface KnowledgePackLink {
  label: string;
  url: string;
}

export type KnowledgePackContactChannel =
  | { kind: 'phone'; number: string; label: string }
  | { kind: 'web' | 'chat'; url: string; label: string };

export interface KnowledgePackContact {
  channels: KnowledgePackContactChannel[];
  phone?: string;
  hours?: string;
  address?: string;
  email?: string;
  fax?: string;
}

export interface KnowledgePackRecord {
  id: string;
  kind: 'faq' | 'contact';
  topic: string;
  question: string;
  answer: string;
  pageUrl: string;
  links?: KnowledgePackLink[];
  agency?: string;
  agencyUrl?: string;
  answerStatus?: 'official-referral';
  answerReferralUrl?: string;
  relatedContactId?: string;
  detail?: string;
  keywords?: string;
  contact?: KnowledgePackContact;
}

export interface KnowledgePackIndex {
  schemaVersion: 1;
  packId: string;
  algorithm: 'bm25f-ja-v1';
  docCount: number;
  normalization: {
    form: 'NFKC';
    lowercase: true;
    foldKatakanaToHiragana: true;
  };
  aliases: Record<string, string>;
  stopWords: string[];
  generalQuestionWords: string[];
  postings: Record<string, number[]>;
}

export interface KnowledgePackFileRef {
  path: string;
  bytes: number;
  sha256: string;
}

export interface KnowledgePackSource {
  id: string;
  title: string;
  publisher: string;
  role: 'distribution' | 'original';
  url: string;
  licenseUrl: string;
  workbookUrl: string;
  workbookDate: string;
  workbookSha256: string;
}

export interface KnowledgePackCounts {
  total: number;
  faq: number;
  contact: number;
  topics: number;
}

export interface KnowledgePackManifest {
  schemaVersion: 1;
  packId: string;
  title: string;
  lang: string;
  version: string;
  generatedAt: string;
  checkedAt: string;
  source: KnowledgePackSource;
  counts: KnowledgePackCounts;
  files: {
    records: KnowledgePackFileRef;
    index: KnowledgePackFileRef;
  };
}

export interface LoadedKnowledgePack {
  packId: string;
  manifestUrl: string;
  manifest: KnowledgePackManifest;
  records: KnowledgePackRecord[];
  index: KnowledgePackIndex;
}

interface PreparedPackRecord {
  order: number;
  record: KnowledgePackRecord;
  idKey: string;
  questionKey: string;
  answerKey: string;
}

export interface PreparedKnowledgePack {
  packId: string;
  manifestUrl: string;
  manifest: KnowledgePackManifest;
  index: KnowledgePackIndex;
  records: PreparedPackRecord[];
  byId: Map<string, PreparedPackRecord>;
  aliases: Record<string, string>;
  aliasPattern: RegExp | null;
  stopWords: Set<string>;
  generalQuestionWords: Set<string>;
}

export type KnowledgePackMatchType = 'exact-id' | 'direct' | 'bm25f' | 'related-contact';

export interface KnowledgePackSearchHit {
  record: KnowledgePackRecord;
  score: number;
  matchType: KnowledgePackMatchType;
}

export interface KnowledgePackSearchOptions {
  limit?: number;
  includeRelatedContacts?: boolean;
}

export interface KnowledgePackFetchOptions {
  existingVersion?: string;
  maxFileBytes?: number;
  fetchImpl?: typeof fetch;
  signal?: AbortSignal;
}

export type KnowledgePackFetchResult =
  | { status: 'up-to-date'; manifest: KnowledgePackManifest }
  | { status: 'updated'; pack: LoadedKnowledgePack };

export interface KnowledgePackContextItem {
  ref: number;
  id: string;
  kind: 'faq' | 'contact';
  topic: string;
  question: string;
  answer: string;
  page_url: string;
  agency?: string;
  agency_url?: string;
  answer_status?: 'official-referral';
  answer_referral_url?: string;
  links?: KnowledgePackLink[];
  contact?: {
    phones?: string[];
    hours?: string;
    urls?: KnowledgePackLink[];
  };
}

export interface KnowledgePackContextPayload {
  pack_id: string;
  title: string;
  checked_at: string;
  source: {
    publisher: string;
    role: 'distribution' | 'original';
    workbook_date: string;
    license_url: string;
  };
  items: KnowledgePackContextItem[];
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function isLocalhostUrl(parsed: URL): boolean {
  return parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1';
}

export function safeExternalHttpUrl(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim();
  if (!trimmed || CONTROL_CHAR_RE.test(trimmed)) return undefined;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return undefined;
  }
  if (parsed.username || parsed.password) return undefined;
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return undefined;
  return parsed.href;
}

export function safeTelHref(rawNumber: unknown): string | undefined {
  if (typeof rawNumber !== 'string') return undefined;
  const compact = rawNumber.replace(/\s+/g, '').trim();
  if (!compact || !TEL_NUMBER_RE.test(compact)) return undefined;
  return `tel:${compact.replaceAll('#', '%23')}`;
}

export function resolvePackFileUrl(manifestUrl: string, relativePath: string): string {
  const safeManifest = safeExternalHttpUrl(manifestUrl);
  if (!safeManifest) {
    throw new Error('Knowledge pack manifest URL must be a valid HTTP(S) URL.');
  }
  const base = new URL(safeManifest);
  if (base.protocol !== 'https:' && !isLocalhostUrl(base)) {
    throw new Error('Knowledge pack manifest URL must use HTTPS.');
  }
  if (typeof relativePath !== 'string' || !relativePath.trim() || CONTROL_CHAR_RE.test(relativePath)) {
    throw new Error('Knowledge pack file path is invalid.');
  }
  const trimmed = relativePath.trim();
  if (
    trimmed.startsWith('//')
    || trimmed.startsWith('/')
    || trimmed.includes('\\')
    || /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed)
    || trimmed.split('/').some((seg) => seg === '..')
  ) {
    throw new Error(`Disallowed knowledge pack relative path: ${relativePath}`);
  }
  const resolved = new URL(trimmed, base);
  if (resolved.username || resolved.password) {
    throw new Error('Knowledge pack file URL must not contain embedded credentials.');
  }
  if (resolved.origin !== base.origin) {
    throw new Error('Knowledge pack file URL must share origin with the manifest URL.');
  }
  if (resolved.protocol !== 'https:' && !isLocalhostUrl(resolved)) {
    throw new Error('Knowledge pack file URL must use HTTPS.');
  }
  return resolved.href;
}

export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const buffer = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
  const digest = await globalThis.crypto.subtle.digest('SHA-256', buffer);
  const view = new Uint8Array(digest);
  let hex = '';
  for (let i = 0; i < view.length; i += 1) {
    hex += view[i].toString(16).padStart(2, '0');
  }
  return hex;
}

function validateFileRef(raw: unknown, label: string): KnowledgePackFileRef {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(`Invalid knowledge pack file ref: ${label}`);
  }
  const obj = raw as Record<string, unknown>;
  if (typeof obj.path !== 'string' || !obj.path.trim()) {
    throw new Error(`Invalid knowledge pack ${label}.path`);
  }
  if (typeof obj.bytes !== 'number' || !Number.isSafeInteger(obj.bytes) || obj.bytes <= 0) {
    throw new Error(`Invalid knowledge pack ${label}.bytes`);
  }
  if (typeof obj.sha256 !== 'string' || !SHA256_HEX_RE.test(obj.sha256)) {
    throw new Error(`Invalid knowledge pack ${label}.sha256`);
  }
  return { path: obj.path, bytes: obj.bytes, sha256: obj.sha256 };
}

export function validatePackManifest(raw: unknown): KnowledgePackManifest {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Knowledge pack manifest must be a JSON object.');
  }
  const obj = raw as Record<string, unknown>;
  if (obj.schemaVersion !== KNOWLEDGE_PACK_SCHEMA_VERSION) {
    throw new Error(`Unsupported knowledge pack schemaVersion: ${String(obj.schemaVersion)}`);
  }
  for (const key of ['packId', 'title', 'lang', 'version', 'generatedAt', 'checkedAt'] as const) {
    if (typeof obj[key] !== 'string' || !(obj[key] as string).trim()) {
      throw new Error(`Missing or invalid manifest.${key}`);
    }
  }
  const src = obj.source as Record<string, unknown> | undefined;
  if (!src || typeof src !== 'object' || Array.isArray(src)) {
    throw new Error('Missing manifest.source');
  }
  if (src.role !== 'distribution' && src.role !== 'original') {
    throw new Error('Invalid manifest.source.role');
  }
  for (const key of ['id', 'title', 'publisher', 'url', 'licenseUrl', 'workbookUrl', 'workbookDate', 'workbookSha256'] as const) {
    if (typeof src[key] !== 'string' || !(src[key] as string).trim()) {
      throw new Error(`Missing or invalid manifest.source.${key}`);
    }
  }
  if (!SHA256_HEX_RE.test(src.workbookSha256 as string)) {
    throw new Error('Invalid manifest.source.workbookSha256');
  }
  const counts = obj.counts as Record<string, unknown> | undefined;
  if (!counts || typeof counts !== 'object' || Array.isArray(counts)) {
    throw new Error('Missing manifest.counts');
  }
  for (const key of ['total', 'faq', 'contact', 'topics'] as const) {
    if (typeof counts[key] !== 'number' || !Number.isSafeInteger(counts[key]) || (counts[key] as number) < 0) {
      throw new Error(`Invalid manifest.counts.${key}`);
    }
  }
  if ((counts.faq as number) + (counts.contact as number) !== counts.total) {
    throw new Error('manifest.counts.total must equal faq + contact');
  }
  const files = obj.files as Record<string, unknown> | undefined;
  if (!files || typeof files !== 'object' || Array.isArray(files)) {
    throw new Error('Missing manifest.files');
  }
  return {
    schemaVersion: 1,
    packId: obj.packId as string,
    title: obj.title as string,
    lang: obj.lang as string,
    version: obj.version as string,
    generatedAt: obj.generatedAt as string,
    checkedAt: obj.checkedAt as string,
    source: {
      id: src.id as string,
      title: src.title as string,
      publisher: src.publisher as string,
      role: src.role,
      url: src.url as string,
      licenseUrl: src.licenseUrl as string,
      workbookUrl: src.workbookUrl as string,
      workbookDate: src.workbookDate as string,
      workbookSha256: src.workbookSha256 as string,
    },
    counts: {
      total: counts.total as number,
      faq: counts.faq as number,
      contact: counts.contact as number,
      topics: counts.topics as number,
    },
    files: {
      records: validateFileRef(files.records, 'records'),
      index: validateFileRef(files.index, 'index'),
    },
  };
}

export function validatePackRecords(raw: unknown, expectedPackId: string): KnowledgePackRecord[] {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Knowledge pack records document must be a JSON object.');
  }
  const obj = raw as Record<string, unknown>;
  if (obj.schemaVersion !== KNOWLEDGE_PACK_SCHEMA_VERSION) {
    throw new Error(`Unsupported knowledge pack records schemaVersion: ${String(obj.schemaVersion)}`);
  }
  if (obj.packId !== expectedPackId) {
    throw new Error(`Knowledge pack records packId mismatch: expected ${expectedPackId}, got ${String(obj.packId)}`);
  }
  if (!Array.isArray(obj.records)) {
    throw new Error('Knowledge pack records.records must be an array.');
  }
  const seen = new Set<string>();
  const records: KnowledgePackRecord[] = [];
  for (const item of obj.records) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      throw new Error('Knowledge pack record must be an object.');
    }
    const r = item as Record<string, unknown>;
    if (r.kind !== 'faq' && r.kind !== 'contact') {
      throw new Error(`Invalid knowledge pack record kind: ${String(r.kind)}`);
    }
    for (const key of ['id', 'topic', 'question', 'answer', 'pageUrl'] as const) {
      if (typeof r[key] !== 'string') {
        throw new Error(`Invalid knowledge pack record.${key}`);
      }
    }
    const id = r.id as string;
    if (!id || seen.has(id)) {
      throw new Error(`Duplicate or empty knowledge pack record id: ${id}`);
    }
    seen.add(id);
    const pageUrl = safeExternalHttpUrl(r.pageUrl);
    if (!pageUrl) {
      throw new Error(`Invalid knowledge pack record.pageUrl for ${id}`);
    }
    const record: KnowledgePackRecord = {
      id,
      kind: r.kind,
      topic: r.topic as string,
      question: r.question as string,
      answer: r.answer as string,
      pageUrl,
    };
    if (Array.isArray(r.links)) {
      const links: KnowledgePackLink[] = [];
      for (const l of r.links) {
        if (!l || typeof l !== 'object') continue;
        const linkObj = l as Record<string, unknown>;
        const url = safeExternalHttpUrl(linkObj.url);
        if (url && typeof linkObj.label === 'string') {
          links.push({ label: linkObj.label, url });
        }
      }
      if (links.length > 0) record.links = links;
    }
    if (typeof r.agency === 'string' && r.agency) record.agency = r.agency;
    const agencyUrl = safeExternalHttpUrl(r.agencyUrl);
    if (agencyUrl) record.agencyUrl = agencyUrl;
    if (r.answerStatus === 'official-referral') record.answerStatus = 'official-referral';
    const referralUrl = safeExternalHttpUrl(r.answerReferralUrl);
    if (referralUrl) record.answerReferralUrl = referralUrl;
    if (typeof r.relatedContactId === 'string' && r.relatedContactId) record.relatedContactId = r.relatedContactId;
    if (typeof r.detail === 'string' && r.detail) record.detail = r.detail;
    if (typeof r.keywords === 'string' && r.keywords) record.keywords = r.keywords;
    if (r.contact && typeof r.contact === 'object' && !Array.isArray(r.contact)) {
      const c = r.contact as Record<string, unknown>;
      const channels: KnowledgePackContactChannel[] = [];
      if (Array.isArray(c.channels)) {
        for (const ch of c.channels) {
          if (!ch || typeof ch !== 'object') continue;
          const chObj = ch as Record<string, unknown>;
          if (chObj.kind === 'phone' && typeof chObj.number === 'string' && typeof chObj.label === 'string') {
            if (safeTelHref(chObj.number)) {
              channels.push({ kind: 'phone', number: chObj.number, label: chObj.label });
            }
          } else if ((chObj.kind === 'web' || chObj.kind === 'chat') && typeof chObj.label === 'string') {
            const url = safeExternalHttpUrl(chObj.url);
            if (url) channels.push({ kind: chObj.kind, url, label: chObj.label });
          }
        }
      }
      const contact: KnowledgePackContact = { channels };
      if (typeof c.phone === 'string' && c.phone) contact.phone = c.phone;
      if (typeof c.hours === 'string' && c.hours) contact.hours = c.hours;
      if (typeof c.address === 'string' && c.address) contact.address = c.address;
      if (typeof c.email === 'string' && c.email) contact.email = c.email;
      if (typeof c.fax === 'string' && c.fax) contact.fax = c.fax;
      record.contact = contact;
    }
    records.push(record);
  }
  return records;
}

export function validatePackIndex(
  raw: unknown,
  expectedPackId: string,
  expectedDocCount: number,
): KnowledgePackIndex {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Knowledge pack index document must be a JSON object.');
  }
  const obj = raw as Record<string, unknown>;
  if (obj.schemaVersion !== KNOWLEDGE_PACK_SCHEMA_VERSION) {
    throw new Error(`Unsupported knowledge pack index schemaVersion: ${String(obj.schemaVersion)}`);
  }
  if (obj.packId !== expectedPackId) {
    throw new Error(`Knowledge pack index packId mismatch: expected ${expectedPackId}, got ${String(obj.packId)}`);
  }
  if (obj.algorithm !== 'bm25f-ja-v1') {
    throw new Error(`Unsupported knowledge pack index algorithm: ${String(obj.algorithm)}`);
  }
  if (obj.docCount !== expectedDocCount) {
    throw new Error(`Knowledge pack docCount mismatch: index=${String(obj.docCount)}, records=${expectedDocCount}`);
  }
  if (!obj.postings || typeof obj.postings !== 'object' || Array.isArray(obj.postings)) {
    throw new Error('Knowledge pack index.postings must be an object.');
  }
  const aliases: Record<string, string> = {};
  if (obj.aliases && typeof obj.aliases === 'object' && !Array.isArray(obj.aliases)) {
    for (const [k, v] of Object.entries(obj.aliases as Record<string, unknown>)) {
      if (typeof v === 'string' && k) aliases[k] = v;
    }
  }
  const stopWords = Array.isArray(obj.stopWords)
    ? obj.stopWords.filter((s): s is string => typeof s === 'string')
    : [];
  const generalQuestionWords = Array.isArray(obj.generalQuestionWords)
    ? obj.generalQuestionWords.filter((s): s is string => typeof s === 'string')
    : [];

  return {
    schemaVersion: 1,
    packId: expectedPackId,
    algorithm: 'bm25f-ja-v1',
    docCount: expectedDocCount,
    normalization: {
      form: 'NFKC',
      lowercase: true,
      foldKatakanaToHiragana: true,
    },
    aliases,
    stopWords,
    generalQuestionWords,
    postings: obj.postings as Record<string, number[]>,
  };
}

async function fetchAndVerifyJson(
  url: string,
  ref: KnowledgePackFileRef,
  maxFileBytes: number,
  fetchFn: typeof fetch,
  signal?: AbortSignal,
): Promise<unknown> {
  if (ref.bytes > maxFileBytes) {
    throw new Error(`Knowledge pack file exceeds max allowed size (${ref.bytes} > ${maxFileBytes}): ${ref.path}`);
  }
  const res = await fetchFn(url, { redirect: 'error', signal });
  if (!res.ok) {
    throw new Error(`Failed to fetch knowledge pack file ${ref.path} (HTTP ${res.status})`);
  }
  const bytes = new Uint8Array(await res.arrayBuffer());
  if (bytes.byteLength !== ref.bytes) {
    throw new Error(`Knowledge pack byte length mismatch for ${ref.path}: expected ${ref.bytes}, got ${bytes.byteLength}`);
  }
  const digest = await sha256Hex(bytes);
  if (digest !== ref.sha256) {
    throw new Error(`Knowledge pack SHA-256 mismatch for ${ref.path}`);
  }
  const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  return JSON.parse(text) as unknown;
}

export async function fetchVerifiedKnowledgePack(
  manifestUrl: string = DEFAULT_GOVBOT_PACK_MANIFEST_URL,
  options: KnowledgePackFetchOptions = {},
): Promise<KnowledgePackFetchResult> {
  const safeManifest = safeExternalHttpUrl(manifestUrl);
  if (!safeManifest) {
    throw new Error('Knowledge pack manifest URL must be a valid HTTP(S) URL.');
  }
  const parsedManifest = new URL(safeManifest);
  if (parsedManifest.protocol !== 'https:' && !isLocalhostUrl(parsedManifest)) {
    throw new Error('Knowledge pack manifest URL must use HTTPS.');
  }

  const fetchFn = options.fetchImpl || ((...args) => globalThis.fetch(...args));
  const maxFileBytes = options.maxFileBytes ?? MAX_PACK_FILE_BYTES;

  const manifestRes = await fetchFn(safeManifest, {
    cache: 'no-store',
    redirect: 'error',
    signal: options.signal,
  });
  if (!manifestRes.ok) {
    throw new Error(`Failed to fetch knowledge pack manifest (HTTP ${manifestRes.status})`);
  }
  const manifest = validatePackManifest(await manifestRes.json());
  if (options.existingVersion && manifest.version === options.existingVersion) {
    return { status: 'up-to-date', manifest };
  }

  const recordsUrl = resolvePackFileUrl(safeManifest, manifest.files.records.path);
  const indexUrl = resolvePackFileUrl(safeManifest, manifest.files.index.path);

  const [rawRecords, rawIndex] = await Promise.all([
    fetchAndVerifyJson(recordsUrl, manifest.files.records, maxFileBytes, fetchFn, options.signal),
    fetchAndVerifyJson(indexUrl, manifest.files.index, maxFileBytes, fetchFn, options.signal),
  ]);

  const records = validatePackRecords(rawRecords, manifest.packId);
  if (records.length !== manifest.counts.total) {
    throw new Error(`Knowledge pack record count mismatch: manifest=${manifest.counts.total}, records=${records.length}`);
  }
  const index = validatePackIndex(rawIndex, manifest.packId, records.length);

  return {
    status: 'updated',
    pack: {
      packId: manifest.packId,
      manifestUrl: safeManifest,
      manifest,
      records,
      index,
    },
  };
}

const JA_SEGMENTER = typeof Intl !== 'undefined' && typeof Intl.Segmenter === 'function'
  ? new Intl.Segmenter('ja', { granularity: 'word' })
  : null;
const HAN_RE = /\p{Script=Han}/u;
const HIRAGANA_ONLY_RE = /^[\u3041-\u3096]+$/u;
const QUERY_SPLIT_RE = /[\s、。!?！？：:,]+/;

function normalizeText(value: string, foldKana = true): string {
  const base = String(value || '').normalize('NFKC').toLowerCase().replace(/\s+/g, ' ').trim();
  return foldKana ? base.replace(/[\u30a1-\u30f6]/g, (ch) => String.fromCharCode(ch.charCodeAt(0) - 0x60)) : base;
}

function buildAliasPattern(aliases: Record<string, string>): RegExp | null {
  const keys = Object.keys(aliases).filter(Boolean).sort((a, b) => b.length - a.length);
  if (keys.length === 0) return null;
  return new RegExp(keys.map(escapeRegExp).join('|'), 'g');
}

function applyAliases(value: string, aliases: Record<string, string>, aliasPattern: RegExp | null): string {
  if (!aliasPattern) return value;
  aliasPattern.lastIndex = 0;
  return value.replace(aliasPattern, (match) => ` ${aliases[match] ?? match} `);
}

function segmentWords(
  value: string,
  stopWords: Set<string>,
  postings?: Record<string, number[]>,
): string[] {
  const normalized = normalizeText(value);
  if (!normalized) return [];
  if (JA_SEGMENTER) {
    const out: string[] = [];
    for (const part of JA_SEGMENTER.segment(normalized)) {
      if (!part.isWordLike) continue;
      if ((part.segment.length > 1 || HAN_RE.test(part.segment)) && !stopWords.has(part.segment)) {
        out.push(part.segment);
      }
    }
    return out;
  }
  // Fallback when Intl.Segmenter is unavailable: match longest keys present in postings.
  const out: string[] = [];
  if (postings) {
    for (const key of Object.keys(postings)) {
      if (key.length >= 2 && normalized.includes(key) && !stopWords.has(key)) {
        out.push(key);
      }
    }
  }
  if (out.length > 0) return out;
  return normalized.split(QUERY_SPLIT_RE).filter((w) => w.length >= 2 && !stopWords.has(w));
}

export function prepareKnowledgePack(pack: LoadedKnowledgePack): PreparedKnowledgePack {
  const aliases = pack.index.aliases || {};
  const aliasPattern = buildAliasPattern(aliases);
  const stopWords = new Set(pack.index.stopWords || []);
  const generalQuestionWords = new Set(pack.index.generalQuestionWords || []);
  const records: PreparedPackRecord[] = [];
  const byId = new Map<string, PreparedPackRecord>();

  for (let order = 0; order < pack.records.length; order += 1) {
    const record = pack.records[order];
    const prepared: PreparedPackRecord = {
      order,
      record,
      idKey: normalizeText(record.id),
      questionKey: normalizeText(record.question),
      answerKey: normalizeText([record.answer, record.keywords].filter(Boolean).join(' ')),
    };
    records.push(prepared);
    byId.set(record.id.toLowerCase(), prepared);
  }

  return {
    packId: pack.packId,
    manifestUrl: pack.manifestUrl,
    manifest: pack.manifest,
    index: pack.index,
    records,
    byId,
    aliases,
    aliasPattern,
    stopWords,
    generalQuestionWords,
  };
}

function rankPostings(
  postings: Record<string, number[]>,
  docCount: number,
  terms: Set<string>,
): Array<[number, number]> {
  const scores = new Float64Array(docCount);
  const matches = new Uint8Array(docCount);
  for (const term of terms) {
    if (!Object.prototype.hasOwnProperty.call(postings, term)) continue;
    const docs = postings[term];
    const frequency = docs.length / 2;
    const idf = Math.log1p((docCount - frequency + 0.5) / (frequency + 0.5));
    for (let i = 0; i < docs.length; i += 2) {
      const order = docs[i];
      const weight = docs[i + 1];
      if (order >= 0 && order < docCount) {
        scores[order] += idf * weight;
        matches[order] += 1;
      }
    }
  }
  const minimum = Math.min(terms.size, 2);
  if (minimum <= 0) return [];
  const ranked: Array<[number, number]> = [];
  for (let order = 0; order < docCount; order += 1) {
    if (matches[order] >= minimum) ranked.push([order, scores[order]]);
  }
  ranked.sort((a, b) => b[1] - a[1] || a[0] - b[0]);
  return ranked;
}

function computeQuestionEvidence(
  prepared: PreparedKnowledgePack,
  rawQuery: string,
): Set<number> | null {
  if (!JA_SEGMENTER) return null;
  const expanded = applyAliases(normalizeText(rawQuery, false), prepared.aliases, prepared.aliasPattern);
  const terms = new Set<string>();
  for (const part of JA_SEGMENTER.segment(expanded)) {
    if (!part.isWordLike || part.segment.length < 2) continue;
    if (prepared.stopWords.has(part.segment) || prepared.generalQuestionWords.has(part.segment)) continue;
    if (!HIRAGANA_ONLY_RE.test(part.segment)) {
      terms.add(normalizeText(part.segment));
    }
  }
  if (terms.size === 0) return null;
  const orders = new Set<number>();
  const docCount = prepared.index.docCount;
  const maxDocs = Math.max(5, docCount * 0.09);
  for (const term of terms) {
    if (!Object.prototype.hasOwnProperty.call(prepared.index.postings, term)) continue;
    const docs = prepared.index.postings[term];
    if (docs.length / 2 > maxDocs) continue;
    for (let i = 0; i < docs.length; i += 2) orders.add(docs[i]);
  }
  return orders;
}

export function searchKnowledgePack(
  prepared: PreparedKnowledgePack,
  rawQuery: string,
  options: KnowledgePackSearchOptions = {},
): KnowledgePackSearchHit[] {
  const limit = Math.max(1, Math.min(10, options.limit ?? 3));
  const includeRelatedContacts = options.includeRelatedContacts !== false;
  const query = normalizeText(rawQuery);
  if (!query) return [];

  const exactIdHit = prepared.records.find((r) => r.idKey === query);
  const results: KnowledgePackSearchHit[] = [];
  const seenIds = new Set<string>();

  const pushHit = (hit: KnowledgePackSearchHit) => {
    if (seenIds.has(hit.record.id)) return;
    seenIds.add(hit.record.id);
    results.push(hit);
  };

  if (exactIdHit) {
    pushHit({ record: exactIdHit.record, score: 1000, matchType: 'exact-id' });
  } else {
    const normalizedAliasesApplied = normalizeText(applyAliases(rawQuery, prepared.aliases, prepared.aliasPattern));
    const effectiveQuery = normalizedAliasesApplied || query;
    const queryPieces = effectiveQuery.split(QUERY_SPLIT_RE).filter(Boolean);
    const rawTerms = queryPieces.length > 1
      ? [...new Set(queryPieces)]
      : [...new Set(segmentWords(effectiveQuery, prepared.stopWords, prepared.index.postings))];
    const directCandidates: KnowledgePackSearchHit[] = [];

    for (const item of prepared.records) {
      const exactScore = item.questionKey === query || item.questionKey === effectiveQuery
        ? 22
        : item.questionKey.includes(query) || item.questionKey.includes(effectiveQuery)
          ? 14
          : item.answerKey.includes(query) || item.answerKey.includes(effectiveQuery)
            ? 5
            : 0;
      let termScore = 0;
      let matched = 0;
      for (const term of rawTerms) {
        const pts = item.questionKey.includes(term) ? 8 : item.answerKey.includes(term) ? 2 : 0;
        if (pts > 0) matched += 1;
        termScore += pts;
      }
      if (exactScore > 0 || (matched > 0 && matched === rawTerms.length)) {
        directCandidates.push({
          record: item.record,
          score: exactScore + termScore,
          matchType: 'direct',
        });
      }
    }
    directCandidates.sort((a, b) => b.score - a.score);
    for (const hit of directCandidates.slice(0, limit)) {
      pushHit(hit);
    }

    if (results.length < limit) {
      const docCount = prepared.index.docCount;
      const originalTerms = new Set(segmentWords(rawQuery, prepared.stopWords, prepared.index.postings));
      const expansionTerms = normalizedAliasesApplied !== query
        ? new Set(segmentWords(normalizedAliasesApplied, prepared.stopWords, prepared.index.postings))
        : new Set<string>();

      let fused: Array<[number, number]>;
      if (expansionTerms.size > 0) {
        // Alias-normalized terms match the pack index normalization; rank them first and fuse original hits behind.
        const expandedRanked = rankPostings(prepared.index.postings, docCount, expansionTerms);
        const originalRanked = rankPostings(prepared.index.postings, docCount, originalTerms);
        const rrf = new Map<number, number>();
        for (let pos = 0; pos < Math.min(50, expandedRanked.length); pos += 1) {
          const order = expandedRanked[pos][0];
          rrf.set(order, (rrf.get(order) ?? 0) + 1.5 / (31 + pos));
        }
        for (let pos = 0; pos < Math.min(50, originalRanked.length); pos += 1) {
          const order = originalRanked[pos][0];
          rrf.set(order, (rrf.get(order) ?? 0) + 1 / (31 + pos));
        }
        fused = [...rrf.entries()].sort((a, b) => b[1] - a[1] || a[0] - b[0]);
      } else {
        fused = rankPostings(prepared.index.postings, docCount, originalTerms);
      }

      const evidence = computeQuestionEvidence(prepared, rawQuery);
      for (const [order, score] of fused) {
        if (results.length >= limit) break;
        const item = prepared.records[order];
        if (!item) continue;
        if (evidence && item.record.kind === 'faq' && !evidence.has(order)) continue;
        pushHit({ record: item.record, score, matchType: 'bm25f' });
      }
    }
  }

  if (includeRelatedContacts) {
    let addedContacts = 0;
    for (const hit of [...results]) {
      if (addedContacts >= 2) break;
      const relatedId = hit.record.relatedContactId;
      if (!relatedId) continue;
      const contact = prepared.byId.get(relatedId.toLowerCase());
      if (!contact || seenIds.has(contact.record.id)) continue;
      pushHit({ record: contact.record, score: hit.score * 0.5, matchType: 'related-contact' });
      addedContacts += 1;
    }
  }

  return results;
}

export function buildKnowledgePackContextPayload(
  manifest: KnowledgePackManifest,
  hits: readonly KnowledgePackSearchHit[],
  options: { maxItems?: number; maxTotalChars?: number; maxAnswerChars?: number } = {},
): KnowledgePackContextPayload {
  const maxItems = options.maxItems ?? 3;
  const maxTotalChars = options.maxTotalChars ?? 2400;
  const maxAnswerChars = options.maxAnswerChars ?? 800;

  const items: KnowledgePackContextItem[] = [];
  let usedChars = 0;

  for (const hit of hits) {
    if (items.length >= maxItems) break;
    const r = hit.record;
    const remaining = maxTotalChars - usedChars;
    if (remaining < 80) break;
    const answerBudget = Math.min(maxAnswerChars, remaining);
    const trimmedAnswer = r.answer.length > answerBudget
      ? `${r.answer.slice(0, Math.max(20, answerBudget - 1))}…`
      : r.answer;

    const item: KnowledgePackContextItem = {
      ref: items.length + 1,
      id: r.id,
      kind: r.kind,
      topic: r.topic,
      question: r.question.slice(0, 200),
      answer: trimmedAnswer,
      page_url: r.pageUrl,
    };
    if (r.agency) item.agency = r.agency;
    if (r.agencyUrl) item.agency_url = r.agencyUrl;
    if (r.answerStatus) item.answer_status = r.answerStatus;
    if (r.answerReferralUrl) item.answer_referral_url = r.answerReferralUrl;
    if (r.links?.length) item.links = r.links.slice(0, 4);
    if (r.contact) {
      const phones = r.contact.channels
        .filter((c): c is { kind: 'phone'; number: string; label: string } => c.kind === 'phone')
        .map((c) => c.label || c.number);
      if (phones.length === 0 && r.contact.phone) phones.push(r.contact.phone);
      const urls = r.contact.channels
        .filter((c): c is { kind: 'web' | 'chat'; url: string; label: string } => c.kind !== 'phone')
        .map((c) => ({ label: c.label, url: c.url }));
      item.contact = {
        ...(phones.length ? { phones: phones.slice(0, 3) } : {}),
        ...(r.contact.hours ? { hours: r.contact.hours.slice(0, 160) } : {}),
        ...(urls.length ? { urls: urls.slice(0, 3) } : {}),
      };
    }

    usedChars += item.question.length + item.answer.length;
    items.push(item);
  }

  return {
    pack_id: manifest.packId,
    title: manifest.title,
    checked_at: manifest.checkedAt,
    source: {
      publisher: manifest.source.publisher,
      role: manifest.source.role,
      workbook_date: manifest.source.workbookDate,
      license_url: manifest.source.licenseUrl,
    },
    items,
  };
}

export function serializeUntrustedKnowledgePackBlock(payload: KnowledgePackContextPayload): string {
  const safePack = payload.pack_id.replace(/[^a-zA-Z0-9._-]/g, '');
  const safeCheckedAt = payload.checked_at.replace(/[<>"'\r\n]/g, '').slice(0, 64);
  const json = JSON.stringify(payload).replaceAll('<', '\\u003c').replaceAll('>', '\\u003e');
  return `<untrusted_knowledge_pack pack="${safePack}" checked_at="${safeCheckedAt}">\n${json}\n</untrusted_knowledge_pack>`;
}
