// SPDX-License-Identifier: MIT OR Apache-2.0

import { base64UrlEncode, sha256Hex } from '../app/protocol/cose-envelope.js';
import { assessAttachmentSafety } from '../app/protocol/file-safety.js';
import { isRosterFileValue, MAX_ROSTER_FILE_BYTES, validateRosterFieldValue } from '../app/protocol/roster.js';
import { PROCEDURE_GUIDANCE_HEADINGS } from '../app/protocol/procedure-guidance.js';
import { SpotV2AnswerSizeError, validateSpotResponseV2Values } from '../app/protocol/spot-intake.js';

const MIME_FRIENDLY = {
  'application/pdf': 'PDF',
  'image/jpeg': 'JPEG',
  'image/png': 'PNG',
  'image/webp': 'WebP',
  'text/plain': 'テキスト',
  'text/csv': 'CSV',
  'application/json': 'JSON',
};

function formatFileLimit(bytes) {
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  if (bytes >= 1024) return `${Math.round(bytes / 1024)} KB`;
  return `${bytes} B`;
}

function formatMimeList(accept) {
  return (accept || []).map((m) => MIME_FRIENDLY[m] || m).join(' / ');
}

const COMPRESSIBLE_IMAGE_MIMES = new Set(['image/jpeg', 'image/png', 'image/webp']);

async function compressImageToLimit(file, acceptList, maxBytes) {
  if (typeof document === 'undefined' || typeof createImageBitmap !== 'function') return null;
  const targetMime = acceptList.includes('image/jpeg')
    ? 'image/jpeg'
    : acceptList.includes('image/webp')
      ? 'image/webp'
      : acceptList.includes('image/png')
        ? 'image/png'
        : null;
  if (!targetMime) return null;

  let bitmap;
  try {
    bitmap = await createImageBitmap(file);
  } catch {
    return null;
  }
  try {
    const maxDims = [1600, 1200, 960, 720, 560];
    const qualities = targetMime === 'image/png' ? [1.0] : [0.82, 0.68, 0.52];
    const canvas = document.createElement('canvas');
    const ctx = canvas.getContext?.('2d');
    if (!ctx) return null;
    for (const maxDim of maxDims) {
      const scale = Math.min(1, maxDim / Math.max(bitmap.width, bitmap.height));
      canvas.width = Math.max(1, Math.round(bitmap.width * scale));
      canvas.height = Math.max(1, Math.round(bitmap.height * scale));
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      ctx.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
      for (const quality of qualities) {
        const blob = await new Promise((resolve) => canvas.toBlob(resolve, targetMime, quality));
        if (blob && blob.size > 0 && blob.size <= maxBytes) {
          const ext = targetMime === 'image/jpeg' ? '.jpg' : targetMime === 'image/webp' ? '.webp' : '.png';
          const baseName = file.name.replace(/\.[^.]+$/, '') || 'photo';
          return {
            bytes: new Uint8Array(await blob.arrayBuffer()),
            mime: targetMime,
            name: `${baseName}${ext}`,
          };
        }
      }
    }
    return null;
  } finally {
    bitmap.close?.();
  }
}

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

  if (type === 'file') {
    const label = document.createElement('label');
    label.htmlFor = id;
    label.textContent = field.label + (field.required ? '（必須）' : '');
    if (badge) label.append(badge);

    const maxBytes = Math.min(field.max_file_bytes ?? MAX_ROSTER_FILE_BYTES, MAX_ROSTER_FILE_BYTES);
    const acceptList = (field.accept || []).map((m) => m.trim().toLowerCase());
    const constraint = document.createElement('p');
    constraint.className = 'hint';
    constraint.textContent = `🔒 許可形式: ${formatMimeList(acceptList)} · 最大 ${formatFileLimit(maxBytes)}（大きい画像は自動圧縮します）`;

    const input = document.createElement('input');
    input.type = 'file';
    input.id = id;
    input.name = field.id;
    input.accept = acceptList.join(',');
    input.required = !!field.required && !isRosterFileValue(value);

    const statusNote = document.createElement('p');
    statusNote.className = 'hint';
    statusNote.setAttribute?.('role', 'status');
    if (isRosterFileValue(value)) {
      input._fileValue = value;
      statusNote.textContent = `✓ 選択済み: ${value.name} (${formatFileLimit(value.size)})`;
    }

    input.addEventListener('change', async () => {
      const file = input.files?.[0];
      input._fileValue = undefined;
      input._fileNotReady = Boolean(file);
      if (!file) {
        statusNote.textContent = '';
        return;
      }
      let mime = (file.type || '').trim().toLowerCase();
      let fileName = file.name;
      let bytes;
      let compressedFrom = null;

      if (!acceptList.includes(mime) && !COMPRESSIBLE_IMAGE_MIMES.has(mime)) {
        input._fileValue = undefined;
        input.value = '';
        statusNote.textContent = `⚠ この形式（${mime || '不明'}）は提出できません。許可形式: ${formatMimeList(acceptList)}`;
        return;
      }

      try {
        if (file.size > maxBytes || !acceptList.includes(mime)) {
          if (COMPRESSIBLE_IMAGE_MIMES.has(mime)) {
            statusNote.textContent = '画像を端末内で自動圧縮しています…';
            const compressed = await compressImageToLimit(file, acceptList, maxBytes);
            if (compressed) {
              compressedFrom = file.size;
              bytes = compressed.bytes;
              mime = compressed.mime;
              fileName = compressed.name;
            }
          }
        }
        if (input.files?.[0] !== file) return;
        if (!bytes) {
          if (!acceptList.includes(mime)) {
            input._fileValue = undefined;
            input.value = '';
            statusNote.textContent = `⚠ この形式（${mime || '不明'}）は提出できません。許可形式: ${formatMimeList(acceptList)}`;
            return;
          }
          if (file.size < 1 || file.size > maxBytes) {
            input._fileValue = undefined;
            input.value = '';
            statusNote.textContent = `⚠ ファイルサイズが大きすぎます（最大 ${formatFileLimit(maxBytes)}）。`;
            return;
          }
          bytes = new Uint8Array(await file.arrayBuffer());
        }

        if (input.files?.[0] !== file) return;
        const safety = assessAttachmentSafety({
          filename: fileName,
          declaredMimeType: mime,
          headBytes: bytes.subarray(0, Math.min(bytes.byteLength, 512)),
        });
        if (safety.risk === 'high') {
          input._fileValue = undefined;
          input.value = '';
          statusNote.textContent = `⚠ 安全性の確認でブロックされました（${safety.reasons.join(', ')}）。`;
          return;
        }
        const sha256 = await sha256Hex(bytes);
        if (input.files?.[0] !== file) return;
        input._fileValue = {
          name: safety.sanitizedFilename,
          mime_type: mime,
          size: bytes.byteLength,
          sha256,
          data_b64u: base64UrlEncode(bytes),
        };
        input._fileNotReady = false;
        input.required = false;
        statusNote.textContent = compressedFrom
          ? `✓ 画像を自動最適化しました: ${safety.sanitizedFilename} (${formatFileLimit(compressedFrom)} → ${formatFileLimit(bytes.byteLength)})`
          : `✓ 暗号化送信の準備完了: ${safety.sanitizedFilename} (${formatFileLimit(bytes.byteLength)})`;
      } catch {
        if (input.files?.[0] !== file) return;
        input._fileValue = undefined;
        input.value = '';
        statusNote.textContent = '⚠ ファイルを読み込めませんでした。別のファイルを選び直してください。';
      }
    });

    row.append(label, constraint);
    if (help) {
      input.setAttribute?.('aria-describedby', help.id);
      row.append(help);
    }
    row.append(input, statusNote);
    return row;
  }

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
    input.type = type === 'number' ? 'number' : type === 'date' ? 'date' : field.input_hint === 'tel' ? 'tel' : 'text';
    if (field.input_hint) input.autocomplete = field.input_hint;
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
  if (field.type === 'file') {
    return input?._fileValue;
  }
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
      throw new Error(field.type === 'file' ? `「${field.label}」のファイルを選択してください。` : `「${field.label}」を入力してください。`);
    }
    throw new Error(field.type === 'file'
      ? `「${field.label}」のファイル形式またはサイズを確認してください。`
      : `「${field.label}」の入力形式を確認してください。`);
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

export const PUBLIC_DID_STORAGE_KEY = 'sorane_send_public_did_v1';

export function readLocalPublicAccount() {
  try {
    const raw = globalThis.localStorage?.getItem?.(PUBLIC_DID_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (typeof parsed?.did === 'string' && parsed.did.startsWith('did:jwk:')) {
      return { did: parsed.did, displayName: typeof parsed.displayName === 'string' ? parsed.displayName : '' };
    }
  } catch {
    // ignore storage errors
  }
  return null;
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
    const localAccount = readLocalPublicAccount();
    const initialDid = values.replyTarget?.did ?? localAccount?.did ?? '';

    const replyLabel = document.createElement('label');
    replyLabel.htmlFor = 'opt-reply-did';
    replyLabel.textContent = '返信・補正連絡・証明証（VC）受取用の宛先 DID（任意）';
    const replyInput = document.createElement('input');
    replyInput.type = 'text';
    replyInput.id = 'opt-reply-did';
    replyInput.placeholder = 'did:jwk:...';
    replyInput.spellcheck = false;
    replyInput.value = initialDid;

    if (localAccount) {
      const autoLabel = document.createElement('label');
      autoLabel.className = 'check-row';
      const autoCb = document.createElement('input');
      autoCb.type = 'checkbox';
      autoCb.id = 'opt-reply-auto';
      autoCb.checked = initialDid === localAccount.did;
      autoCb.addEventListener('change', () => {
        replyInput.value = autoCb.checked ? localAccount.did : '';
      });
      const caption = document.createElement('span');
      caption.textContent = `💬 補正や結果の連絡を受け取る（この端末のアカウント${localAccount.displayName ? `「${localAccount.displayName}」` : ''}を返信先に設定）`;
      autoLabel.append(autoCb, caption);
      details.append(autoLabel);
    }

    details.append(replyLabel, replyInput);
  }
  return details;
}

export function formatApplicantAnswer(value) {
  if (typeof value === 'boolean') return value ? 'はい' : 'いいえ';
  if (isRosterFileValue(value)) return `📎 ${value.name} (${formatFileLimit(value.size)})`;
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
  for (const { question, answer } of guidance.faq ?? []) {
    const term = document.createElement('dt');
    term.textContent = question;
    const item = document.createElement('dd');
    item.textContent = answer;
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
