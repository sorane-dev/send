// SPDX-License-Identifier: MIT OR Apache-2.0
// Attachment resolution and safe inline preview card builder for /app/.

import { base64UrlDecode } from './protocol/cose-envelope.js';
import { assessAttachmentSafety } from './protocol/file-safety.js';
import {
  isRosterBlobFileValue,
  isRosterCredentialAttachmentValue,
  isRosterFileValue,
} from './protocol/roster.js';
import { downloadSpotAttachmentBlob } from './protocol/spot-intake.js';
import {
  downloadBlobFile,
  formatFileSize,
  getRelayApiBase,
  getSafePreviewKind,
  isDeclaredPreviewableMime,
  sha256Hex,
} from './shared-utils.js';

export function createAttachmentManager({ getIdentity, toast }) {
  const activeDetailBlobUrls = new Set();

  function revokeDetailBlobUrls() {
    for (const url of activeDetailBlobUrls) {
      try { URL.revokeObjectURL(url); } catch { /* ignore */ }
    }
    activeDetailBlobUrls.clear();
  }

  async function resolveRosterAttachment(fileVal) {
    const identity = getIdentity();
    if (isRosterBlobFileValue(fileVal)) {
      const relays = identity.manifest?.relays?.length
        ? identity.manifest.relays
        : [{ priority: 1, url: getRelayApiBase(identity.relayUrl), provider: 'cloudflare' }];
      const downloaded = await downloadSpotAttachmentBlob(relays, fileVal, {
        rootPrivateJwk: identity.signing.privateJwk,
        rootPublicJwk: identity.signing.publicJwk,
      });
      if (downloaded.safety?.risk === 'high') {
        throw new Error(`高リスクファイルのため表示・保存をブロックしました (${downloaded.safety.reasons.join(', ')})`);
      }
      return {
        bytes: downloaded.bytes,
        safety: downloaded.safety,
        preview: getSafePreviewKind(downloaded.bytes, fileVal, downloaded.safety),
      };
    }
    if (isRosterFileValue(fileVal)) {
      const bytes = base64UrlDecode(fileVal.data_b64u);
      const actualHash = await sha256Hex(bytes);
      if (actualHash !== fileVal.sha256) {
        throw new Error('ファイルの整合性（SHA-256）検証に失敗しました');
      }
      const safety = assessAttachmentSafety({
        filename: fileVal.name,
        declaredMimeType: fileVal.mime_type,
        headBytes: bytes.subarray(0, Math.min(bytes.byteLength, 512)),
      });
      if (safety.risk === 'high') {
        throw new Error(`高リスクファイルのため表示・保存をブロックしました (${safety.reasons.join(', ')})`);
      }
      return {
        bytes,
        safety,
        preview: getSafePreviewKind(bytes, fileVal, safety),
      };
    }
    throw new Error('未対応の添付ファイル形式です');
  }

  function buildAttachmentCard(fileVal) {
    const card = document.createElement('div');
    card.className = 'attachment-card';

    if (isRosterCredentialAttachmentValue(fileVal)) {
      const head = document.createElement('div');
      head.className = 'attachment-card-head';
      const meta = document.createElement('div');
      meta.className = 'attachment-meta';
      const titleEl = document.createElement('strong');
      titleEl.textContent = `🪪 ${fileVal.label || 'デジタル証明書（VC 提示）'}`;
      const fmtBadge = document.createElement('span');
      fmtBadge.className = 'attachment-mime-badge';
      fmtBadge.textContent = fileVal.format;
      meta.append(titleEl, fmtBadge);
      head.append(meta);
      card.append(head);

      if (fileVal.vct || fileVal.doctype) {
        const typeEl = document.createElement('p');
        typeEl.className = 'small muted';
        typeEl.textContent = `種別: ${fileVal.vct || fileVal.doctype}`;
        card.append(typeEl);
      }
      const claims = Object.entries(fileVal.disclosed_claims || {});
      if (claims.length > 0) {
        const list = document.createElement('ul');
        list.className = 'small';
        for (const [k, v] of claims) {
          const li = document.createElement('li');
          li.textContent = `${k}: ${String(v)}`;
          list.append(li);
        }
        card.append(list);
      }
      return card;
    }

    const head = document.createElement('div');
    head.className = 'attachment-card-head';

    const meta = document.createElement('div');
    meta.className = 'attachment-meta';
    const nameEl = document.createElement('span');
    nameEl.textContent = `📎 ${fileVal.name || '添付ファイル'}`;
    meta.append(nameEl);
    if (fileVal.size) {
      const sizeEl = document.createElement('span');
      sizeEl.className = 'small muted';
      sizeEl.textContent = formatFileSize(fileVal.size);
      meta.append(sizeEl);
    }
    if (fileVal.mime_type) {
      const mimeEl = document.createElement('span');
      mimeEl.className = 'attachment-mime-badge';
      mimeEl.textContent = fileVal.mime_type;
      meta.append(mimeEl);
    }

    const actions = document.createElement('div');
    actions.className = 'btn-row';

    const previewBox = document.createElement('div');
    previewBox.className = 'attachment-preview-box hidden';

    let cached = null;
    const ensureResolved = async () => {
      if (!cached) cached = await resolveRosterAttachment(fileVal);
      return cached;
    };

    if (isDeclaredPreviewableMime(fileVal.mime_type)) {
      const previewBtn = document.createElement('button');
      previewBtn.type = 'button';
      previewBtn.className = 'btn small-btn';
      previewBtn.textContent = 'プレビューを表示';
      previewBtn.addEventListener('click', async () => {
        if (!previewBox.classList.contains('hidden')) {
          previewBox.classList.add('hidden');
          previewBtn.textContent = 'プレビューを表示';
          return;
        }
        previewBtn.disabled = true;
        previewBtn.textContent = '復号・検証中...';
        try {
          const resolved = await ensureResolved();
          previewBox.replaceChildren();
          if (resolved.preview.kind === 'image') {
            const url = URL.createObjectURL(new Blob([resolved.bytes], { type: resolved.preview.mime }));
            activeDetailBlobUrls.add(url);
            const img = document.createElement('img');
            img.className = 'attachment-preview-img';
            img.src = url;
            img.alt = resolved.safety.sanitizedFilename || '添付画像プレビュー';
            previewBox.append(img);
          } else if (resolved.preview.kind === 'pdf') {
            const url = URL.createObjectURL(new Blob([resolved.bytes], { type: 'application/pdf' }));
            activeDetailBlobUrls.add(url);
            const frame = document.createElement('iframe');
            frame.className = 'attachment-pdf-frame';
            frame.src = url;
            frame.title = resolved.safety.sanitizedFilename || '添付 PDF プレビュー';
            const openRow = document.createElement('div');
            openRow.className = 'btn-row';
            const openLink = document.createElement('a');
            openLink.className = 'btn small-btn';
            openLink.href = url;
            openLink.target = '_blank';
            openLink.rel = 'noopener';
            openLink.textContent = '別タブで開く ↗';
            openRow.append(openLink);
            previewBox.append(frame, openRow);
          } else {
            const msg = document.createElement('p');
            msg.className = 'attachment-error';
            msg.textContent = 'このファイルは安全上の理由によりインラインプレビューできません。「復号して保存」をご利用ください。';
            previewBox.append(msg);
          }
          previewBox.classList.remove('hidden');
          previewBtn.textContent = 'プレビューを隠す';
        } catch (err) {
          previewBox.replaceChildren();
          const msg = document.createElement('p');
          msg.className = 'attachment-error';
          msg.textContent = err.message || 'プレビューを読み込めませんでした';
          previewBox.append(msg);
          previewBox.classList.remove('hidden');
          previewBtn.textContent = 'プレビューを表示';
        } finally {
          previewBtn.disabled = false;
        }
      });
      actions.append(previewBtn);
    }

    const saveBtn = document.createElement('button');
    saveBtn.type = 'button';
    saveBtn.className = 'btn small-btn';
    saveBtn.textContent = '復号して保存';
    saveBtn.addEventListener('click', async () => {
      saveBtn.disabled = true;
      try {
        const resolved = await ensureResolved();
        downloadBlobFile(
          resolved.safety.sanitizedFilename || fileVal.name || 'attachment',
          new Blob([resolved.bytes], { type: 'application/octet-stream' }),
        );
        toast(`「${resolved.safety.sanitizedFilename || fileVal.name}」を復号・検証して保存しました`, 'ok');
      } catch (err) {
        toast(err.message || '添付ファイルを取得できませんでした', 'err');
      } finally {
        saveBtn.disabled = false;
      }
    });
    actions.append(saveBtn);

    head.append(meta, actions);
    card.append(head, previewBox);
    return card;
  }

  return {
    revokeDetailBlobUrls,
    resolveRosterAttachment,
    buildAttachmentCard,
  };
}
