// SPDX-License-Identifier: MIT OR Apache-2.0

import type { RosterField } from './roster.js';

export const PROCEDURE_GUIDANCE_HEADINGS = {
  overview: '対象・申請方法',
  purpose: '目的摘要',
  instructions: '入力要領',
  documents: '必要書類',
  deadline: '締切',
  contact: '問い合わせ先',
} as const;

type GuidanceSection = keyof typeof PROCEDURE_GUIDANCE_HEADINGS;
export type ProcedureGuidance = Partial<Record<GuidanceSection, string>> & {
  faq?: Array<{ question: string; answer: string }>;
};
export const PROCEDURE_GUIDANCE_KEYS = [...Object.keys(PROCEDURE_GUIDANCE_HEADINGS), 'faq'];
export type ProcedureInputHint = 'name' | 'tel';
export const PROCEDURE_FIELD_HELP_LIMIT = 160;

export function isProcedureFieldHelp(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0 && value.length <= PROCEDURE_FIELD_HELP_LIMIT;
}

export function validateProcedureGuidance(raw: unknown): ProcedureGuidance {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('applicant_guide must be a mapping');
  }
  const { faq, ...sections } = raw as Record<string, unknown>;
  const entries = Object.entries(sections);
  for (const [key, value] of entries) {
    if (!Object.hasOwn(PROCEDURE_GUIDANCE_HEADINGS, key) || typeof value !== 'string'
      || !value.trim() || value.length > 240) {
      throw new Error(`applicant_guide.${key} must be a supported section with 1 to 240 characters`);
    }
  }
  // Canonical section order keeps the signed form digest stable after loading.
  const result: ProcedureGuidance = Object.fromEntries(Object.keys(PROCEDURE_GUIDANCE_HEADINGS).flatMap((key) => {
    const value = sections[key] as string | undefined;
    return value === undefined ? [] : [[key, value.trim()]];
  }));
  if (faq !== undefined) {
    if (!Array.isArray(faq) || faq.length === 0 || faq.length > 8) {
      throw new Error('applicant_guide.faq must contain 1 to 8 entries');
    }
    const questions = new Set<string>();
    result.faq = faq.map((entry) => {
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)
        || Object.keys(entry).some((key) => key !== 'question' && key !== 'answer')
        || typeof entry.question !== 'string' || !entry.question.trim() || entry.question.length > 120
        || typeof entry.answer !== 'string' || !entry.answer.trim() || entry.answer.length > 400) {
        throw new Error('Each FAQ entry requires a question (1 to 120 characters) and an answer (1 to 400 characters)');
      }
      const question = entry.question.trim();
      const key = faqQuestionKey(question);
      if (!key || questions.has(key)) throw new Error('FAQ questions must be distinct');
      questions.add(key);
      return { question, answer: entry.answer.trim() };
    });
  }
  return result;
}

function faqQuestionKey(question: string): string {
  return question.normalize('NFKC').toLowerCase().replace(/[\s?。!]+/g, '');
}

const topics = {
  purpose: /利用目的|目的摘要|何に使|何のため|purpose/i,
  documents: /添付|書類|写真|証拠|持ち物|document|attach/i,
  deadline: /締切|期限|期日|いつまで|deadline|due date/i,
  contact: /問(?:い)?合(?:わ)?せ|連絡先|窓口|contact/i,
  overview: /対象|申請方法|申請でき|誰が|どうやって|eligible|how to apply/i,
  instructions: /入力要領|記入要領|instructions/i,
} as const;

export function answerProcedureQuestion(question: string, guide: ProcedureGuidance = {}, field?: RosterField & { input_help?: string }): string {
  const questionKey = faqQuestionKey(question);
  const faq = guide.faq?.find((entry) => faqQuestionKey(entry.question) === questionKey);
  if (faq) return faq.answer;
  const keys = (Object.keys(topics) as GuidanceSection[]).filter((key) => topics[key].test(question));
  if (keys.length) {
    return keys.map((key) => {
      const heading = PROCEDURE_GUIDANCE_HEADINGS[key];
      return guide[key] ? `${heading}\n${guide[key]}` : `${heading}はこの招待の案内に記載されていません。主催者に確認してください。`;
    }).join('\n\n');
  }
  if (field && /この[欄項]|項目|何を[書入]|書き方|記入|入力|what should i enter/i.test(question)) {
    const instructions: Record<RosterField['type'], string> = {
      text: '回答を文字で入力してください。',
      textarea: '回答を文章で入力してください。改行も使えます。',
      number: '数値を入力してください。',
      boolean: '「はい」か「いいえ」を選んでください。',
      date: '年月日を選んでください。入力する場合は YYYY-MM-DD 形式です。',
      select: '選択肢から1つ選んでください。',
      multiselect: '当てはまる選択肢を選んでください。複数選べます。',
      file: '指定された形式・サイズ上限のファイルを選んでください。端末内で暗号化して送信します。',
      repeatable_group: '「行を追加」ボタンで必要な人数・件数分を追加して入力してください。',
    };
    return [
      `${field.label}（${field.required ? '必須' : '任意'}）`,
      field.input_help,
      instructions[field.type],
    ].filter(Boolean).join('\n');
  }
  return 'この招待の案内からは回答できません。利用目的・対象・必要書類・締切・問い合わせ先を尋ねるか、主催者に確認してください。';
}
