// SPDX-License-Identifier: MIT OR Apache-2.0

import { base64UrlEncode, sha256Hex } from '../app/protocol/cose-envelope.js';
import { assessAttachmentSafety } from '../app/protocol/file-safety.js';
import {
  isRosterAnyFileValue, isRosterBlobFileValue, isRosterCredentialAttachmentValue, isRosterFieldVisible, isRosterFileListValue,
  isRosterFileValue, isRosterGroupValue, MAX_ROSTER_BLOB_FILE_BYTES, MAX_ROSTER_FILE_BYTES,
  validateRosterFieldValue,
} from '../app/protocol/roster.js';
import { PROCEDURE_GUIDANCE_HEADINGS } from '../app/protocol/procedure-guidance.js';
import { SpotV2AnswerSizeError, validateSpotResponseV2Values } from '../app/protocol/spot-intake.js';

export function isPendingBlobUpload(value) {
  return Boolean(
    value
    && typeof value === 'object'
    && !Array.isArray(value)
    && value._pendingBlob === true
    && value.bytes instanceof Uint8Array
    && typeof value.name === 'string'
    && typeof value.mime_type === 'string',
  );
}

function isFileLikeItem(value) {
  return isRosterAnyFileValue(value) || isPendingBlobUpload(value);
}

function isFileLikeList(value) {
  return Array.isArray(value) && value.length > 0 && value.every(isFileLikeItem);
}

function normalizeForPreUploadValidation(field, value) {
  if (field.type !== 'file') return value;
  const toMockBlob = (item) => {
    if (!isPendingBlobUpload(item)) return item;
    return {
      name: item.name,
      mime_type: item.mime_type,
      size: item.size,
      sha256: item.sha256,
      doc_id: 'pending_upload',
      blob_ref: {
        blob_id: '0'.repeat(64),
        plain_sha256: item.sha256,
        blob_key: 'pending',
        blob_iv: 'pending',
        filename: item.name,
        mime_type: item.mime_type,
        size: item.size,
      },
      ...(item.captured_at ? { captured_at: item.captured_at } : {}),
    };
  };
  if (Array.isArray(value)) return value.map(toMockBlob);
  return toMockBlob(value);
}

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

export function renderFieldControl(field, isV2, { prefix = 'answer-', value = undefined, explicitBoolean = false, deferIdClaim = false } = {}) {
  const type = isV2 ? field.type : 'textarea';
  const row = document.createElement('div');
  row.dataset.fieldId = field.id;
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
  const idClaimBadge = isV2 && field.from_id_claim
    ? Object.assign(document.createElement('span'), {
        className: 'id-claim-badge',
        textContent: '🪪 証明書から自動転記',
      })
    : null;

  if (type === 'repeatable_group') {
    const fieldset = document.createElement('fieldset');
    fieldset.className = 'repeatable-group';
    fieldset.id = id;
    fieldset.dataset.fieldId = field.id;
    const legend = document.createElement('legend');
    legend.textContent = field.label + (field.required ? '（必須）' : '');
    if (badge) legend.append(badge);
    fieldset.append(legend);
    if (help) {
      fieldset.setAttribute('aria-describedby', help.id);
      fieldset.append(help);
    }

    const maxItems = field.max_items ?? 10;
    const rowsWrap = document.createElement('div');
    rowsWrap.className = 'repeatable-rows';
    const addBtn = document.createElement('button');
    addBtn.type = 'button';
    addBtn.className = 'button secondary small-btn';
    addBtn.textContent = `＋ ${field.label}を追加`;

    let rowSeq = 0;
    const syncAddState = () => {
      addBtn.disabled = rowsWrap.childElementCount >= maxItems;
    };
    const appendGroupRow = (rowVal = {}) => {
      if (rowsWrap.childElementCount >= maxItems) return;
      const idx = rowSeq++;
      const itemWrap = document.createElement('div');
      itemWrap.className = 'repeatable-row';
      itemWrap.dataset.rowIndex = String(idx);
      const subPrefix = `${id}-r${idx}-`;
      for (const sf of field.subfields || []) {
        itemWrap.append(renderFieldControl(sf, true, {
          prefix: subPrefix,
          value: rowVal && typeof rowVal === 'object' ? rowVal[sf.id] : undefined,
          explicitBoolean: true,
        }));
      }
      const removeBtn = document.createElement('button');
      removeBtn.type = 'button';
      removeBtn.className = 'button secondary small-btn';
      removeBtn.textContent = 'この行を削除';
      removeBtn.addEventListener('click', () => {
        itemWrap.remove();
        syncAddState();
        fieldset.dispatchEvent(new Event('change', { bubbles: true }));
      });
      itemWrap.append(removeBtn);
      rowsWrap.append(itemWrap);
      syncAddState();
    };

    const initialRows = Array.isArray(value) ? value : [];
    if (initialRows.length > 0) {
      for (const item of initialRows) appendGroupRow(item);
    } else if (field.required) {
      appendGroupRow();
    }

    addBtn.addEventListener('click', () => {
      appendGroupRow();
      fieldset.dispatchEvent(new Event('change', { bubbles: true }));
    });
    fieldset.append(rowsWrap, addBtn);
    row.append(fieldset);
    return row;
  }

  if (type === 'file') {
    const label = document.createElement('label');
    label.htmlFor = id;
    label.textContent = field.label + (field.required ? '（必須）' : '');
    if (badge) label.append(badge);

    const isBlobMode = field.storage_mode === 'blob';
    const maxFiles = field.max_files ?? 1;
    const maxCap = isBlobMode ? MAX_ROSTER_BLOB_FILE_BYTES : MAX_ROSTER_FILE_BYTES;
    const defaultMax = isBlobMode ? 10 * 1024 * 1024 : MAX_ROSTER_FILE_BYTES;
    const maxBytes = Math.min(field.max_file_bytes ?? defaultMax, maxCap);
    const acceptList = (field.accept || []).map((m) => m.trim().toLowerCase());
    const constraint = document.createElement('p');
    constraint.className = 'hint';
    constraint.textContent = isBlobMode
      ? `🔒 許可形式: ${formatMimeList(acceptList)} · 最大 ${formatFileLimit(maxBytes)} / 枚${maxFiles > 1 ? `（最大 ${maxFiles} 枚）` : ''}（E2EE暗号化Blob送信）`
      : `🔒 許可形式: ${formatMimeList(acceptList)} · 最大 ${formatFileLimit(maxBytes)}${maxFiles > 1 ? `（最大 ${maxFiles} ファイル）` : ''}（大きい画像は自動圧縮します）`;

    const input = document.createElement('input');
    input.type = 'file';
    input.id = id;
    input.name = field.id;
    input.accept = acceptList.join(',');
    input.multiple = maxFiles > 1;

    const existingList = isFileLikeList(value) ? [...value] : isFileLikeItem(value) ? [value] : [];
    input.required = !!field.required && existingList.length === 0;

    const statusNote = document.createElement('p');
    statusNote.className = 'hint';
    statusNote.setAttribute?.('role', 'status');

    const fileListEl = document.createElement('ul');
    fileListEl.className = 'file-selection-list';

    const syncFileList = (items) => {
      const fileInput = /** @type {any} */ (input);
      if (maxFiles > 1) {
        fileInput._fileValue = items.length ? [...items] : undefined;
      } else {
        fileInput._fileValue = items[0];
      }
      input.required = !!field.required && items.length === 0;
      if (typeof fileListEl.replaceChildren === 'function') fileListEl.replaceChildren();
      else if (Array.isArray(fileListEl.children)) fileListEl.children.length = 0;
      for (const [idx, item] of items.entries()) {
        const li = document.createElement('li');
        li.textContent = `📎 ${item.name} (${formatFileLimit(item.size)}) `;
        const rm = document.createElement('button');
        rm.type = 'button';
        rm.className = 'button secondary small-btn';
        rm.textContent = '削除';
        rm.addEventListener('click', () => {
          items.splice(idx, 1);
          syncFileList(items);
          statusNote.textContent = items.length ? `✓ ${items.length} 件選択中` : '';
          input.dispatchEvent(new Event('change', { bubbles: true }));
        });
        li.append(rm);
        fileListEl.append(li);
      }
    };

    const currentItems = [...existingList];
    if (currentItems.length > 0) {
      syncFileList(currentItems);
      statusNote.textContent = currentItems.length === 1
        ? `✓ 選択済み: ${currentItems[0].name} (${formatFileLimit(currentItems[0].size)})`
        : `✓ 選択済み: ${currentItems.length} 件`;
    }

    input.addEventListener('change', async () => {
      const selectedFiles = [...(input.files || [])];
      if (!selectedFiles.length) {
        if (maxFiles === 1) {
          currentItems.length = 0;
          syncFileList(currentItems);
          statusNote.textContent = '';
        }
        return;
      }
      if (maxFiles === 1) {
        currentItems.length = 0;
      }
      /** @type {any} */ (input)._fileNotReady = true;
      let addedCount = 0;
      let lastNote = '';

      for (const file of selectedFiles) {
        if (currentItems.length >= maxFiles) {
          lastNote = `⚠ 最大 ${maxFiles} ファイルまで添付できます。`;
          break;
        }
        let mime = (file.type || '').trim().toLowerCase();
        let fileName = file.name;
        let bytes;
        let compressedFrom = null;

        if (!acceptList.includes(mime) && !COMPRESSIBLE_IMAGE_MIMES.has(mime)) {
          lastNote = `⚠ この形式（${mime || '不明'}）は提出できません。許可形式: ${formatMimeList(acceptList)}`;
          continue;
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
          if (!bytes) {
            if (!acceptList.includes(mime)) {
              lastNote = `⚠ この形式（${mime || '不明'}）は提出できません。許可形式: ${formatMimeList(acceptList)}`;
              continue;
            }
            if (file.size < 1 || file.size > maxBytes) {
              lastNote = `⚠ ファイルサイズが大きすぎます（最大 ${formatFileLimit(maxBytes)}）。`;
              continue;
            }
            bytes = new Uint8Array(await file.arrayBuffer());
          }

          const safety = assessAttachmentSafety({
            filename: fileName,
            declaredMimeType: mime,
            headBytes: bytes.subarray(0, Math.min(bytes.byteLength, 512)),
          });
          if (safety.risk === 'high') {
            lastNote = `⚠ 安全性の確認でブロックされました（${safety.reasons.join(', ')}）。`;
            continue;
          }
          const sha256 = await sha256Hex(bytes);
          const item = isBlobMode
            ? {
                _pendingBlob: true,
                name: safety.sanitizedFilename,
                mime_type: mime,
                size: bytes.byteLength,
                sha256,
                bytes,
                captured_at: new Date().toISOString(),
              }
            : {
                name: safety.sanitizedFilename,
                mime_type: mime,
                size: bytes.byteLength,
                sha256,
                data_b64u: base64UrlEncode(bytes),
              };
          currentItems.push(item);
          addedCount++;
          lastNote = compressedFrom
            ? `✓ 画像を自動最適化しました: ${safety.sanitizedFilename} (${formatFileLimit(compressedFrom)} → ${formatFileLimit(bytes.byteLength)})`
            : `✓ 暗号化送信の準備完了: ${safety.sanitizedFilename} (${formatFileLimit(bytes.byteLength)})`;
        } catch {
          lastNote = '⚠ ファイルを読み込めませんでした。別のファイルを選び直してください。';
        }
      }

      /** @type {any} */ (input)._fileNotReady = false;
      syncFileList(currentItems);
      if (maxFiles > 1) input.value = '';
      else if (addedCount === 0) input.value = '';
      statusNote.textContent = maxFiles > 1 && addedCount > 1
        ? `✓ ${currentItems.length} 件のファイルを暗号化送信向けに準備しました。`
        : lastNote;
    });

    row.append(label, constraint);
    if (help) {
      input.setAttribute?.('aria-describedby', help.id);
      row.append(help);
    }
    row.append(input, statusNote, fileListEl);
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
  label.textContent = field.label + (field.required && !(deferIdClaim && field.from_id_claim) ? '（必須）' : '');
  if (badge) label.append(badge);
  if (idClaimBadge) label.append(idClaimBadge);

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
  input.required = !!field.required && !(deferIdClaim && field.from_id_claim);
  if (deferIdClaim && field.from_id_claim && !input.placeholder) {
    input.placeholder = '本人確認カードから自動転記（手入力で照合も可）';
  }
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
  if (field.type === 'repeatable_group') {
    const groupEl = container.querySelector(`#${prefix}${field.id}`);
    if (!groupEl) return undefined;
    const rows = [];
    for (const rowEl of groupEl.querySelectorAll('.repeatable-row')) {
      const idx = rowEl.dataset.rowIndex;
      const subPrefix = `${prefix}${field.id}-r${idx}-`;
      const rowData = {};
      let hasAny = false;
      for (const sf of field.subfields || []) {
        const sv = readFieldControl(rowEl, sf, subPrefix);
        if (sv !== undefined) {
          rowData[sf.id] = sv;
          hasAny = true;
        }
      }
      if (hasAny) rows.push(rowData);
    }
    return rows.length ? rows : undefined;
  }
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

export function syncFieldVisibility(container, fields, prefix = 'answer-') {
  const values = Object.create(null);
  for (const field of fields) {
    const val = readFieldControl(container, field, prefix);
    if (val !== undefined) values[field.id] = val;
  }
  for (const field of fields) {
    if (!field.visible_when) continue;
    const row = container.querySelector(`[data-field-id="${field.id}"]`);
    if (!row) continue;
    const visible = isRosterFieldVisible(field, values);
    row.hidden = !visible;
    for (const el of row.querySelectorAll('input, select, textarea')) {
      if (el.dataset.origRequired === undefined) {
        el.dataset.origRequired = el.required ? '1' : '0';
      }
      el.required = visible && el.dataset.origRequired === '1';
      el.disabled = !visible;
    }
  }
  return values;
}

export function checkedFieldAnswer(field, value, { deferIdClaim = false } = {}) {
  if (deferIdClaim && field.from_id_claim
    && (value === undefined || (typeof value === 'string' && !value.trim()))) {
    return undefined;
  }
  try {
    const normalized = normalizeForPreUploadValidation(field, value);
    validateRosterFieldValue(field, normalized);
    return value;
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

export function checkApplicantAnswers(fields, values, { deferIdClaim = false } = {}) {
  try {
    const normalizedValues = Object.create(null);
    for (const field of fields) {
      if (Object.hasOwn(values, field.id)) {
        normalizedValues[field.id] = normalizeForPreUploadValidation(field, values[field.id]);
      }
    }
    validateSpotResponseV2Values(fields, normalizedValues, { deferIdClaimFields: deferIdClaim });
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

function formatSingleFileLike(item) {
  if (isRosterCredentialAttachmentValue(item)) {
    const claims = Object.entries(item.disclosed_claims || {})
      .slice(0, 3)
      .map(([k, v]) => `${k}: ${v}`)
      .join(' / ');
    const title = item.label || 'ウォレット証明書';
    return claims ? `🪪 ${title}（${claims}）` : `🪪 ${title}`;
  }
  return `📎 ${item.name} (${formatFileLimit(item.size)})`;
}

export function formatApplicantAnswer(value) {
  if (typeof value === 'boolean') return value ? 'はい' : 'いいえ';
  if (isFileLikeItem(value)) return formatSingleFileLike(value);
  if (isFileLikeList(value)) return value.map((item) => formatSingleFileLike(item)).join('、');
  if (isRosterGroupValue(value)) {
    if (!value.length) return '未入力';
    return value.map((row, i) => `${i + 1}) ${Object.values(row).map((v) => formatApplicantAnswer(v)).join(' / ')}`).join('；');
  }
  if (Array.isArray(value)) return value.join('、') || '未入力';
  return value === undefined || value === '' ? '未入力' : String(value);
}

export function renderAnswerSummary(fields, values, options = {}, editField, { deferIdClaim = false } = {}) {
  const list = document.createElement('dl');
  list.className = 'answer-summary';
  const add = (label, value, fieldId, displayOverride) => {
    const row = document.createElement('div');
    const header = document.createElement('dt');
    header.textContent = label;
    const answer = document.createElement('dd');
    answer.textContent = displayOverride ?? formatApplicantAnswer(value);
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
  for (const field of fields) {
    if (!isRosterFieldVisible(field, values)) continue;
    const hasVal = Object.hasOwn(values, field.id);
    const val = hasVal ? values[field.id] : undefined;
    const autoText = deferIdClaim && field.from_id_claim && (val === undefined || val === '')
      ? '🪪 本人確認カードから自動転記'
      : undefined;
    add(field.label, val, field.id, autoText);
  }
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
  const refreshVisibility = () => syncFieldVisibility(fields, form.fields, prefix);
  refreshVisibility();
  fields.addEventListener('input', () => {
    refreshVisibility();
    result.replaceChildren();
  });
  fields.addEventListener('change', () => {
    refreshVisibility();
    result.replaceChildren();
  });
  button.addEventListener('click', () => {
    try {
      const rawValues = syncFieldVisibility(fields, form.fields, prefix);
      const values = Object.create(null);
      for (const field of form.fields) {
        if (!isRosterFieldVisible(field, rawValues)) continue;
        const checked = checkedFieldAnswer(field, rawValues[field.id]);
        if (checked !== undefined) values[field.id] = checked;
      }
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
