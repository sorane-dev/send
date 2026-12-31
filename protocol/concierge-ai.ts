// SPDX-License-Identifier: MIT OR Apache-2.0
// On-device AI draft candidate extraction & fail-closed sanitizer for /app/guide/ (WP-B4).
//
// Security invariants:
// 1. Local-only: uses browser-native OnDeviceLanguageModelProvider (never cloud LLMs).
// 2. Fail-closed schema validation: drops unknown keys, hallucinated options, invalid dates.
// 3. No restricted / My Number extraction: NEVER populates `sensitivity: 'restricted'` or
//    `individual_number` / `my_number` / `personal_number` fields from free text or LLM output.
// 4. Confirmation-gated: returns candidate drafts only; caller MUST obtain explicit user approval
//    before writing into form values (zero auto-commit / zero auto-submit).

import { OnDeviceLanguageModelProvider, type AiProvider } from './ai-assistant.js';
import type { RosterField, RosterFieldValue } from './roster.js';
import type { SpotFormV2 } from './spot-intake.js';

export type DraftCandidateSource = 'on-device-llm' | 'rule';

export interface DraftCandidate {
  fieldId: string;
  label: string;
  value: string | number | boolean | string[];
  source: DraftCandidateSource;
  reason?: string;
}

export interface DraftExtractionResult {
  usedOnDeviceAi: boolean;
  candidates: DraftCandidate[];
}

const MY_NUMBER_KEY_RE = /^(?:individual_number|my_number|personal_number)$/i;
const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

/** Hard privacy boundary: restricted or My Number fields are NEVER eligible for AI draft extraction. */
export function isRestrictedOrMyNumberField(field: RosterField & { from_id_claim?: string }): boolean {
  if (field.sensitivity === 'restricted') return true;
  if (MY_NUMBER_KEY_RE.test(field.id)) return true;
  if (typeof field.from_id_claim === 'string' && MY_NUMBER_KEY_RE.test(field.from_id_claim)) return true;
  return false;
}

function isExtractableField(field: RosterField, existingValues: Record<string, RosterFieldValue>): boolean {
  if (isRestrictedOrMyNumberField(field)) return false;
  if (field.type === 'file' || field.type === 'repeatable_group') return false;
  const cur = existingValues[field.id];
  if (cur !== undefined && cur !== null && String(cur).trim() !== '') return false;
  return true;
}

function isValidIsoDate(s: string): boolean {
  if (!ISO_DATE_RE.test(s)) return false;
  const [y, m, d] = s.split('-').map(Number);
  const dt = new Date(Date.UTC(y, m - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() + 1 === m && dt.getUTCDate() === d;
}

function matchSelectOption(raw: string, options: readonly string[]): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (options.includes(trimmed)) return trimmed;
  const norm = trimmed.normalize('NFKC').toLowerCase();
  const exactNorm = options.find((opt) => opt.normalize('NFKC').toLowerCase() === norm);
  if (exactNorm) return exactNorm;
  const partial = options.filter((opt) => {
    const optNorm = opt.normalize('NFKC').toLowerCase();
    return optNorm.includes(norm) || norm.includes(optNorm);
  });
  return partial.length === 1 ? partial[0] : null;
}

function coerceCandidateValue(field: RosterField, raw: unknown): string | number | boolean | string[] | null {
  if (raw === null || raw === undefined) return null;
  switch (field.type) {
    case 'text':
    case 'textarea': {
      if (typeof raw !== 'string') return null;
      const trimmed = raw.trim();
      if (!trimmed) return null;
      const maxLen = field.type === 'textarea' ? 500 : 120;
      return trimmed.slice(0, maxLen);
    }
    case 'date': {
      if (typeof raw !== 'string') return null;
      const trimmed = raw.trim();
      return isValidIsoDate(trimmed) ? trimmed : null;
    }
    case 'number': {
      if (typeof raw === 'number' && Number.isSafeInteger(raw)) return raw;
      if (typeof raw === 'string' && /^-?\d+$/.test(raw.trim())) {
        const n = Number(raw.trim());
        return Number.isSafeInteger(n) ? n : null;
      }
      return null;
    }
    case 'boolean': {
      if (typeof raw === 'boolean') return raw;
      if (raw === 'true' || raw === 'はい') return true;
      if (raw === 'false' || raw === 'いいえ') return false;
      return null;
    }
    case 'select': {
      if (typeof raw !== 'string' || !field.options?.length) return null;
      return matchSelectOption(raw, field.options);
    }
    case 'multiselect': {
      if (!field.options?.length) return null;
      const items = Array.isArray(raw) ? raw : (typeof raw === 'string' ? [raw] : []);
      const matched = new Set<string>();
      for (const item of items) {
        if (typeof item !== 'string') continue;
        const opt = matchSelectOption(item, field.options);
        if (opt) matched.add(opt);
      }
      return matched.size > 0 ? Array.from(matched) : null;
    }
    default:
      return null;
  }
}

/** Builds a bounded, privacy-preserving system + user prompt for on-device LLM draft extraction. */
export function buildOnDeviceDraftExtractionPrompt(
  form: SpotFormV2,
  userText: string,
  existingValues: Record<string, RosterFieldValue> = {},
): { system: string; user: string; extractableFields: RosterField[] } {
  const extractableFields = form.fields.filter((f) => isExtractableField(f, existingValues));
  const fieldSpecs = extractableFields.map((f) => ({
    id: f.id,
    label: f.label,
    type: f.type,
    ...(f.options?.length ? { options: f.options } : {}),
  }));

  const system = [
    'あなたは行政・窓口申請の下書き候補抽出アシスタントです。',
    '利用者の入力文に明示されている情報だけを抽出し、指定された JSON オブジェクトのみを出力してください。',
    '推測・創作は厳禁です。入力文に書かれていない項目は絶対に含めないでください。',
    'select / multiselect は提示された options のいずれかの完全一致文字列のみを出力してください。',
    'date は YYYY-MM-DD 形式のみ許可します。',
    '出力は純粋な JSON オブジェクト1つのみ（説明文なし）としてください。',
  ].join('\n');

  const user = JSON.stringify({
    procedure: form.title,
    fields: fieldSpecs,
    user_text: String(userText || '').trim().slice(0, 1000),
  });

  return { system, user, extractableFields };
}

function extractJsonObjectString(raw: string): string | null {
  const trimmed = String(raw || '').trim();
  const fence = trimmed.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const candidate = fence ? fence[1].trim() : trimmed;
  const start = candidate.indexOf('{');
  const end = candidate.lastIndexOf('}');
  if (start < 0 || end <= start) return null;
  return candidate.slice(start, end + 1);
}

/**
 * Strictly parses and validates raw LLM JSON output against `form.fields`,
 * rejecting unknown keys, restricted/My Number fields, already-filled fields, and invalid types/options.
 */
export function parseAndSanitizeDraftCandidates(
  rawModelOutput: string,
  form: SpotFormV2,
  existingValues: Record<string, RosterFieldValue> = {},
  source: DraftCandidateSource = 'on-device-llm',
): DraftCandidate[] {
  const jsonStr = extractJsonObjectString(rawModelOutput);
  if (!jsonStr) return [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(jsonStr);
  } catch {
    return [];
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return [];
  const obj = parsed as Record<string, unknown>;

  const out: DraftCandidate[] = [];
  for (const field of form.fields) {
    if (!isExtractableField(field, existingValues)) continue;
    if (!Object.hasOwn(obj, field.id)) continue;
    const coerced = coerceCandidateValue(field, obj[field.id]);
    if (coerced === null) continue;
    out.push({
      fieldId: field.id,
      label: field.label,
      value: coerced,
      source,
      reason: source === 'on-device-llm' ? '端末内 AI が入力文から抽出' : '入力文から候補抽出',
    });
  }
  return out;
}

/**
 * Deterministic zero-AI fallback extractor for free-text applicant input.
 * Works 100% offline in browsers without Chrome Prompt API / LanguageModel.
 */
export function extractDeterministicDraftHints(
  form: SpotFormV2,
  userText: string,
  existingValues: Record<string, RosterFieldValue> = {},
): DraftCandidate[] {
  const text = String(userText || '').trim();
  if (!text) return [];
  const norm = text.normalize('NFKC');
  const out: DraftCandidate[] = [];
  const seen = new Set<string>();

  for (const field of form.fields) {
    if (!isExtractableField(field, existingValues)) continue;

    // 1. Select / Multiselect unambiguous option match
    if (field.type === 'select' && field.options?.length) {
      const hits = field.options.filter((opt) => {
        const optNorm = opt.normalize('NFKC');
        if (norm.includes(optNorm)) return true;
        // Also match clean stem before Japanese parentheses (e.g. "自己判定方式（写真のみ）" -> "自己判定方式" or "自己判定")
        const stem = optNorm.split(/[（(]/)[0].trim();
        if (stem.length >= 3 && norm.includes(stem)) return true;
        const shortStem = stem.replace(/方式$/, '').trim();
        return shortStem.length >= 3 && norm.includes(shortStem);
      });
      if (hits.length === 1) {
        out.push({
          fieldId: field.id,
          label: field.label,
          value: hits[0],
          source: 'rule',
          reason: '入力文のキーワードに一致',
        });
        seen.add(field.id);
        continue;
      }
    }

    if (field.type === 'multiselect' && field.options?.length) {
      const hits = field.options.filter((opt) => {
        const optNorm = opt.normalize('NFKC');
        const stem = optNorm.split(/[（(]/)[0].trim();
        return norm.includes(optNorm) || (stem.length >= 3 && norm.includes(stem));
      });
      if (hits.length > 0) {
        out.push({
          fieldId: field.id,
          label: field.label,
          value: hits,
          source: 'rule',
          reason: '入力文のキーワードに一致',
        });
        seen.add(field.id);
        continue;
      }
    }

    // 2. Name extraction from explicit self-introduction ("山田太郎です" / "氏名は山田太郎")
    if ((field.id === 'full_name' || field.id === 'name') && field.type === 'text') {
      const m = norm.match(/(?:氏名[は:：\s]*|名前[は:：\s]*|^)([\u4E00-\u9FFF\u3040-\u309F\u30A0-\u30FF]{1,10}(?:[\s　][\u4E00-\u9FFF\u3040-\u309F\u30A0-\u30FF]{1,10})?)(?:です|と申します|と言います)/);
      if (m?.[1] && m[1].trim().length >= 2) {
        const nameVal = m[1].trim();
        if (!/^(?:避難|申請|相談|台風|地震|自宅|窓口|証明)/.test(nameVal)) {
          out.push({
            fieldId: field.id,
            label: field.label,
            value: nameVal,
            source: 'rule',
            reason: '入力文の自己紹介から抽出',
          });
          seen.add(field.id);
          continue;
        }
      }
    }

    // 3. Phone number extraction
    if ((field.id.includes('phone') || field.id.includes('tel')) && field.type === 'text') {
      const m = norm.match(/\b(0\d{1,4}-\d{1,4}-\d{3,4}|0[789]0\d{8})\b/);
      if (m?.[1]) {
        out.push({
          fieldId: field.id,
          label: field.label,
          value: m[1],
          source: 'rule',
          reason: '入力文の電話番号から抽出',
        });
        seen.add(field.id);
        continue;
      }
    }

    // 4. Explicit ISO or Japanese YYYY年M月D日 date extraction (only if 1 date field or unambiguous)
    if (field.type === 'date' && !seen.has(field.id)) {
      const iso = norm.match(/\b(\d{4}-\d{2}-\d{2})\b/);
      const jp = norm.match(/(\d{4})年(\d{1,2})月(\d{1,2})日/);
      const dateStr = iso
        ? iso[1]
        : jp
          ? `${jp[1]}-${jp[2].padStart(2, '0')}-${jp[3].padStart(2, '0')}`
          : null;
      if (dateStr && isValidIsoDate(dateStr)) {
        const isBirthField = field.id.includes('birth');
        const mentionsBirth = /生年月日|生まれ/.test(norm);
        if ((isBirthField && mentionsBirth) || (!isBirthField && !mentionsBirth)) {
          out.push({
            fieldId: field.id,
            label: field.label,
            value: dateStr,
            source: 'rule',
            reason: '入力文の日付から抽出',
          });
          seen.add(field.id);
        }
      }
    }
  }

  return out;
}

/**
 * Extracts confirmation-required draft candidates from free text using browser-native
 * OnDeviceLanguageModelProvider when available, with deterministic fail-closed fallback.
 */
export async function extractDraftCandidatesWithOnDeviceAi(params: {
  form: SpotFormV2;
  userText: string;
  existingValues?: Record<string, RosterFieldValue>;
  provider?: AiProvider;
  signal?: AbortSignal;
}): Promise<DraftExtractionResult> {
  const existingValues = params.existingValues ?? {};
  const prompt = buildOnDeviceDraftExtractionPrompt(params.form, params.userText, existingValues);
  if (prompt.extractableFields.length === 0 || !String(params.userText || '').trim()) {
    return { usedOnDeviceAi: false, candidates: [] };
  }

  const provider = params.provider ?? new OnDeviceLanguageModelProvider();
  // Enforce local_only trust zone strictly (never send applicant text to cloud LLMs)
  if (provider.capabilities.trustZone !== 'local_only') {
    throw new Error('Draft extraction strictly requires a local_only AI provider');
  }

  let llmCandidates: DraftCandidate[] = [];
  let usedOnDeviceAi = false;

  try {
    if (await provider.isAvailable()) {
      let rawOutput = '';
      for await (const chunk of provider.complete({
        messages: [
          { role: 'system', content: prompt.system },
          { role: 'user', content: prompt.user },
        ],
        maxTokens: 320,
        signal: params.signal,
      })) {
        rawOutput += chunk;
        if (rawOutput.length > 8192) break;
      }
      usedOnDeviceAi = true;
      llmCandidates = parseAndSanitizeDraftCandidates(rawOutput, params.form, existingValues, 'on-device-llm');
    }
  } catch {
    usedOnDeviceAi = false;
  }

  const ruleCandidates = extractDeterministicDraftHints(params.form, params.userText, existingValues);
  if (llmCandidates.length === 0) {
    return { usedOnDeviceAi, candidates: ruleCandidates };
  }

  // Merge: prefer on-device LLM candidate per field, supplement with deterministic hints for unextracted fields
  const byId = new Map<string, DraftCandidate>();
  for (const c of llmCandidates) byId.set(c.fieldId, c);
  for (const c of ruleCandidates) {
    if (!byId.has(c.fieldId)) byId.set(c.fieldId, c);
  }
  return { usedOnDeviceAi, candidates: Array.from(byId.values()) };
}
