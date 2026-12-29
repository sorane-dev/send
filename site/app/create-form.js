// SPDX-License-Identifier: MIT OR Apache-2.0
// Intake creation presets and procedure Markdown builder for /app/.

import { parseAcceptList, yamlQuote } from './shared-utils.js';

export const PRESETS = {
  shelter: {
    idPrefix: 'shelter-evacuee-simple',
    kindLabel: '避難所・被災者台帳',
    defaultTitle: '第一小学校 避難所受付',
    defaultOverview: '避難所の入所受付・安否確認・支援のための登録です。回答内容は受付担当の端末のみで復号されます。',
    fields: [
      { id: 'full_name', label: '氏名', type: 'text', required: true, dedup_key: true, input_hint: 'name' },
      { id: 'kana', label: 'フリガナ', type: 'text', required: false },
      { id: 'birth_date', label: '生年月日', type: 'date', required: false, dedup_key: true },
      { id: 'pre_disaster_address', label: '被災前住所', type: 'text', required: false, dedup_key: true, input_help: '分かる範囲で記入してください' },
      { id: 'shelter_type', label: '避難区分', type: 'select', required: true, options: ['避難所内', '車中泊', '在宅避難', '親戚宅', '福祉避難所'] },
      { id: 'zone_or_room', label: '区画・班', type: 'text', required: false, input_help: '例: 体育館 A班' },
      { id: 'household_id', label: '世帯 ID（任意）', type: 'text', required: false, input_help: '同じ ID を入力するとご家族をまとめて管理できます' },
      { id: 'household_size', label: '世帯人数', type: 'number', required: false },
      { id: 'consent_safety_disclosure', label: '安否照会への公開同意', type: 'select', required: true, options: ['公開可', '非公開', '支援措置（厳格非公開）'] },
      { id: 'needs_assistance', label: '要配慮事項あり', type: 'boolean', required: false },
      { id: 'assistance_notes', label: '配慮が必要なこと・アレルギー等（任意）', type: 'textarea', required: false },
    ],
  },
  application: {
    idPrefix: 'intake-application',
    kindLabel: '申請・書類提出',
    defaultTitle: 'オンライン申請・書類提出受付',
    defaultOverview: '申請内容と必要書類を暗号化して提出できます。提出内容は審査担当の端末のみで復号されます。',
    fields: [
      { id: 'full_name', label: '氏名', type: 'text', required: true, input_hint: 'name' },
      { id: 'affiliation', label: '所属・住所など', type: 'text', required: false },
      { id: 'contact_info', label: '連絡先（電話またはメール）', type: 'text', required: true },
      { id: 'application_details', label: '申請・届出の内容', type: 'textarea', required: true },
      { id: 'attachment', label: '添付書類（PDF・写真など）', type: 'file', required: false, accept_hint: 'pdf, jpg, png' },
    ],
  },
  survey: {
    idPrefix: 'intake-survey',
    kindLabel: 'かんたん受付',
    defaultTitle: 'イベント参加受付・アンケート',
    defaultOverview: '必要事項をご入力ください。回答内容は主催者の端末のみで復号されます。',
    fields: [
      { id: 'full_name', label: 'お名前', type: 'text', required: true, input_hint: 'name' },
      { id: 'attendance', label: '参加区分', type: 'select', required: true, options: ['現地参加', 'オンライン参加', '資料のみ希望'] },
      { id: 'comment', label: 'ご質問・連絡事項（任意）', type: 'textarea', required: false },
    ],
  },
};

export function createFieldRowElement(initial = {}, { list, onRemoved, onValidationError }) {
  const row = document.createElement('div');
  row.className = 'builder-field-row';
  row.dataset.fieldId = initial.id || '';
  if (initial.dedup_key) row.dataset.dedupKey = 'true';
  if (initial.input_hint) row.dataset.inputHint = initial.input_hint;

  const labelInput = document.createElement('input');
  labelInput.type = 'text';
  labelInput.placeholder = '項目名（例: 氏名）';
  labelInput.setAttribute('aria-label', '項目名');
  labelInput.value = initial.label || '';
  labelInput.maxLength = 64;
  labelInput.required = true;

  const typeSel = document.createElement('select');
  typeSel.setAttribute('aria-label', '回答形式');
  for (const [val, txt] of [
    ['text', '1行テキスト'],
    ['textarea', '複数行テキスト'],
    ['select', '選択式'],
    ['date', '日付'],
    ['number', '数値'],
    ['boolean', 'はい / いいえ'],
    ['file', '📎 ファイル添付'],
  ]) {
    const opt = document.createElement('option');
    opt.value = val;
    opt.textContent = txt;
    typeSel.append(opt);
  }
  typeSel.value = initial.type || 'text';

  const extraInput = document.createElement('input');
  extraInput.type = 'text';
  const syncPlaceholder = () => {
    const hint = typeSel.value === 'select'
      ? '選択肢（カンマ区切り）'
      : typeSel.value === 'file'
        ? '形式（例: pdf, jpg, png）'
        : '入力の補足（任意）';
    extraInput.placeholder = hint;
    extraInput.setAttribute('aria-label', hint);
  };
  syncPlaceholder();
  extraInput.value = initial.type === 'select'
    ? (initial.options || []).join(', ')
    : initial.type === 'file'
      ? (initial.accept_hint || '')
      : (initial.input_help || '');
  typeSel.addEventListener('change', syncPlaceholder);

  const reqLabel = document.createElement('label');
  reqLabel.className = 'check-row';
  const reqCb = document.createElement('input');
  reqCb.type = 'checkbox';
  reqCb.checked = initial.required !== false;
  const reqSpan = document.createElement('span');
  reqSpan.textContent = '必須';
  reqLabel.append(reqCb, reqSpan);

  const delBtn = document.createElement('button');
  delBtn.type = 'button';
  delBtn.className = 'btn small-btn';
  delBtn.textContent = '削除';
  delBtn.addEventListener('click', () => {
    if (list.children.length <= 1) {
      onValidationError('入力項目は 1 つ以上必要です');
      return;
    }
    row.remove();
    onRemoved();
  });

  /** @type {any} */ (row)._refs = { labelInput, typeSel, extraInput, reqCb };
  row.append(labelInput, typeSel, extraInput, reqLabel, delBtn);
  return row;
}

export function buildProcedureMarkdownFromRows({ title, overview, rows, selectedPreset }) {
  if (!title) throw new Error('受付・台帳の名前を入力してください。');
  if (!rows.length) throw new Error('入力項目を 1 つ以上設定してください。');

  const preset = PRESETS[selectedPreset] || PRESETS.survey;
  const tplId = `${preset.idPrefix}-${Date.now().toString(36)}`;
  const lines = [
    '---',
    'schema: sorane.procedure.template.v1',
    `id: ${tplId}`,
    'version: "1.0.0"',
    `title: ${yamlQuote(title)}`,
  ];
  if (overview) {
    lines.push('applicant_guide:');
    lines.push(`  overview: ${yamlQuote(overview)}`);
  }
  lines.push('intake_fields:');
  const usedIds = new Set();
  rows.forEach((row, index) => {
    const { labelInput, typeSel, extraInput, reqCb } = row._refs;
    const label = labelInput.value.trim();
    if (!label) throw new Error(`項目 ${index + 1} の名前を入力してください。`);
    const type = typeSel.value;
    let fieldId = (row.dataset.fieldId || '').trim() || `q_${index + 1}`;
    while (usedIds.has(fieldId)) fieldId = `q_${index + 1}_${usedIds.size}`;
    usedIds.add(fieldId);

    lines.push(`  - id: ${fieldId}`);
    lines.push(`    label: ${yamlQuote(label)}`);
    lines.push(`    type: ${type}`);
    lines.push(`    required: ${reqCb.checked ? 'true' : 'false'}`);
    if (row.dataset.dedupKey === 'true') lines.push('    dedup_key: true');
    if (row.dataset.inputHint) lines.push(`    input_hint: ${row.dataset.inputHint}`);
    if (type === 'select') {
      const options = extraInput.value.split(/[、,]/).map((s) => s.trim()).filter(Boolean);
      if (options.length < 2) throw new Error(`選択式項目「${label}」には選択肢を 2 つ以上カンマ区切りで入力してください。`);
      lines.push('    options:');
      for (const opt of options) lines.push(`      - ${yamlQuote(opt)}`);
    } else if (type === 'file') {
      const accept = parseAcceptList(extraInput.value);
      lines.push('    accept:');
      for (const mime of accept) lines.push(`      - ${yamlQuote(mime)}`);
      lines.push('    storage_mode: blob');
      lines.push('    max_file_bytes: 5242880');
      lines.push('    max_files: 3');
    } else if (extraInput.value.trim()) {
      lines.push(`    input_help: ${yamlQuote(extraInput.value.trim())}`);
    }
  });
  lines.push('---', '', `## ${title}`, '', overview || '必要事項を入力して送信してください。', '');
  return lines.join('\n');
}
