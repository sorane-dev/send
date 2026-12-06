// SPDX-License-Identifier: MIT OR Apache-2.0

import { validateRosterFieldValue } from '../app/protocol/roster.js';
import { PROCEDURE_GUIDANCE_HEADINGS } from '../app/protocol/procedure-guidance.js';
import { SpotV2AnswerSizeError, validateSpotResponseV2Values } from '../app/protocol/spot-intake.js';

export function renderFieldControl(field, isV2, { prefix = 'answer-', value, explicitBoolean = false } = {}) {
  const type = isV2 ? field.type : 'textarea';
  const row = document.createElement('div');
  const id = prefix + field.id;
  const help = isV2 && field.input_help ? document.createElement('p') : null;
  if (help) {
    help.id = `${id}-help`;
    help.className = 'hint';
    help.textContent = field.input_help;
  }

  const badge = isV2 && field.sensitivity === 'restricted'
    ? Object.assign(document.createElement('span'), {
        className: 'role-badge',
        textContent: `🔒 限定閲覧 (${(field.allowed_roles || []).join(', ')})`,
      })
    : null;

  if (type === 'boolean' && !explicitBoolean) {
    const label = document.createElement('label');
    label.className = 'check-row';
    const input = document.createElement('input');
    input.type = 'checkbox';
    input.id = id;
    input.name = field.id;
    input.checked = value === true;
    label.append(input, document.createTextNode(field.label));
    if (badge) label.append(badge);
    row.append(label);
    return row;
  }

  if (type === 'multiselect') {
    const fieldset = document.createElement('fieldset');
    fieldset.className = 'multi-group';
    const legend = document.createElement('legend');
    legend.textContent = field.label + (field.required ? '（必須）' : '');
    if (badge) legend.append(badge);
    fieldset.append(legend);
    if (help) {
      fieldset.setAttribute('aria-describedby', help.id);
      fieldset.append(help);
    }
    for (const opt of field.options || []) {
      const optLabel = document.createElement('label');
      optLabel.className = 'check-row';
      const cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.name = field.id;
      cb.value = opt;
      cb.checked = value?.includes(opt) ?? false;
      optLabel.append(cb, document.createTextNode(opt));
      fieldset.append(optLabel);
    }
    row.append(fieldset);
    return row;
  }

  const label = document.createElement('label');
  label.htmlFor = id;
  label.textContent = field.label + (field.required ? '（必須）' : '');
  if (badge) label.append(badge);

  let input;
  if (type === 'select' || type === 'boolean') {
    input = document.createElement('select');
    const blank = document.createElement('option');
    blank.value = '';
    blank.textContent = '選択してください';
    input.append(blank);
    const choices = type === 'boolean' ? [['true', 'はい'], ['false', 'いいえ']]
      : (field.options || []).map((choice) => [choice, choice]);
    for (const [choice, caption] of choices) {
      const option = document.createElement('option');
      option.value = choice;
      option.textContent = caption;
      input.append(option);
    }
  } else if (type === 'textarea') {
    input = document.createElement('textarea');
    input.rows = 2;
    input.maxLength = 2048;
  } else {
    input = document.createElement('input');
    input.type = type === 'number' ? 'number' : type === 'date' ? 'date' : 'text';
    if (type === 'text') input.maxLength = 2048;
    if (type === 'number') input.step = 'any';
  }
  input.id = id;
  input.name = field.id;
  input.required = !!field.required;
  input.spellcheck = false;
  if (value !== undefined) input.value = String(value);
  row.append(label);
  if (help) {
    input.setAttribute('aria-describedby', help.id);
    row.append(help);
  }
  row.append(input);
  return row;
}

export function readFieldControl(container, field, prefix = 'answer-') {
  if (field.type === 'multiselect') {
    const selected = [...container.querySelectorAll(`input[name="${field.id}"]:checked`)].map((input) => input.value);
    return selected.length || field.required ? selected : undefined;
  }
  const input = container.querySelector(`#${prefix}${field.id}`);
  if (field.type === 'boolean') {
    if (input?.tagName === 'SELECT') return input.value === '' ? undefined : input.value === 'true';
    return Boolean(input?.checked);
  }
  const raw = input?.value ?? '';
  if (raw === '') return undefined;
  return field.type === 'number' ? Number(raw) : raw;
}

export function checkedFieldAnswer(field, value) {
  try {
    return validateRosterFieldValue(field, value);
  } catch {
    if (field.required && (value === undefined || (typeof value === 'string' && !value.trim())
      || (Array.isArray(value) && !value.length))) {
      throw new Error(`「${field.label}」を入力してください。`);
    }
    throw new Error(`「${field.label}」の入力形式を確認してください。`);
  }
}

export function checkApplicantAnswers(fields, values) {
  try {
    validateSpotResponseV2Values(fields, values);
  } catch (error) {
    if (error instanceof SpotV2AnswerSizeError) {
      throw new Error('回答の合計が長すぎます。前の項目に戻るかフォーム入力に切り替え、文章を短くしてください。');
    }
    throw error;
  }
}

export function renderV2Options(form, values = {}) {
  if (!form.allowProxy && !form.allowReplyChannel) return null;
  const details = document.createElement('details');
  details.className = 'spot-options';
  const summary = document.createElement('summary');
  summary.textContent = '任意設定（世帯・代理登録 / 返信先 DID）';
  details.append(summary);

  if (form.allowProxy !== false) {
    const hhLabel = document.createElement('label');
    hhLabel.htmlFor = 'opt-household-id';
    hhLabel.textContent = '世帯・グループ ID（家族まとめ登録用・任意）';
    const hhInput = document.createElement('input');
    hhInput.type = 'text';
    hhInput.id = 'opt-household-id';
    hhInput.placeholder = '例: hh-yamada-01';
    hhInput.spellcheck = false;
    hhInput.value = values.householdId ?? '';

    const proxyLabel = document.createElement('label');
    proxyLabel.htmlFor = 'opt-proxy-relation';
    proxyLabel.textContent = '代理登録の続柄・担当（本人以外が入力する場合・任意）';
    const proxyInput = document.createElement('input');
    proxyInput.type = 'text';
    proxyInput.id = 'opt-proxy-relation';
    proxyInput.placeholder = '例: 家族代表 / 受付スタッフ';
    proxyInput.spellcheck = false;
    proxyInput.value = values.proxyBy?.relation ?? '';

    details.append(hhLabel, hhInput, proxyLabel, proxyInput);
  }

  if (form.allowReplyChannel !== false) {
    const replyLabel = document.createElement('label');
    replyLabel.htmlFor = 'opt-reply-did';
    replyLabel.textContent = '返信・証明証（VC）受取用の宛先 DID（任意）';
    const replyInput = document.createElement('input');
    replyInput.type = 'text';
    replyInput.id = 'opt-reply-did';
    replyInput.placeholder = 'did:jwk:...';
    replyInput.spellcheck = false;
    replyInput.value = values.replyTarget?.did ?? '';
    details.append(replyLabel, replyInput);
  }
  return details;
}

export function formatApplicantAnswer(value) {
  if (typeof value === 'boolean') return value ? 'はい' : 'いいえ';
  if (Array.isArray(value)) return value.join('、') || '未入力';
  return value === undefined || value === '' ? '未入力' : String(value);
}

export function renderAnswerSummary(fields, values, options = {}, editField) {
  const list = document.createElement('dl');
  list.className = 'answer-summary';
  const add = (label, value, fieldId) => {
    const row = document.createElement('div');
    const header = document.createElement('dt');
    header.textContent = label;
    const answer = document.createElement('dd');
    answer.textContent = formatApplicantAnswer(value);
    row.append(header, answer);
    if (editField && fieldId) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'button secondary';
      button.textContent = '修正';
      button.setAttribute('aria-label', `${label}を修正`);
      button.addEventListener('click', () => editField(fieldId));
      answer.append(' ', button);
    }
    list.append(row);
  };
  for (const field of fields) add(field.label, Object.hasOwn(values, field.id) ? values[field.id] : undefined, field.id);
  if (options.householdId) add('世帯・グループ ID', options.householdId);
  if (options.proxyBy) add('代理登録の続柄・担当', options.proxyBy.relation);
  if (options.replyTarget) add('返信先 DID', options.replyTarget.did);
  return list;
}

export function renderApplicantGuidance(guidance) {
  if (!guidance || !Object.keys(guidance).length) return null;
  const details = document.createElement('details');
  details.className = 'applicant-guide';
  const heading = document.createElement('summary');
  heading.textContent = '主催者からの申請案内';
  const list = document.createElement('dl');
  for (const [key, title] of Object.entries(PROCEDURE_GUIDANCE_HEADINGS)) {
    if (!guidance[key]) continue;
    const term = document.createElement('dt');
    term.textContent = title;
    const item = document.createElement('dd');
    item.textContent = guidance[key];
    list.append(term, item);
  }
  details.append(heading, list);
  return details;
}

export function renderApplicantPreview(form) {
  const preview = document.createElement('details');
  const heading = document.createElement('summary');
  heading.textContent = '申請者として試す（テスト入力）';
  const fields = document.createElement('div');
  fields.className = 'applicant-preview-fields';
  const button = document.createElement('button');
  button.type = 'button';
  button.className = 'btn small-btn';
  button.textContent = '確認画面を試す';
  const result = document.createElement('div');
  result.setAttribute('aria-live', 'polite');
  const prefix = 'preview-answer-';
  fields.append(...form.fields.map((field) => renderFieldControl(field, true, { prefix, explicitBoolean: true })));
  fields.addEventListener('input', () => result.replaceChildren());
  button.addEventListener('click', () => {
    try {
      const values = Object.fromEntries(form.fields.map((field) =>
        [field.id, checkedFieldAnswer(field, readFieldControl(fields, field, prefix))]));
      checkApplicantAnswers(form.fields, values);
      result.replaceChildren(renderAnswerSummary(form.fields, values));
    } catch (error) {
      result.textContent = error.message;
    }
  });
  preview.append(heading);
  const guidance = renderApplicantGuidance(form.procedure?.guidance);
  if (guidance) preview.append(guidance);
  preview.append(fields, button, result);
  return preview;
}
