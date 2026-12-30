// SPDX-License-Identifier: MIT OR Apache-2.0
/**
 * Browser entrypoint for `soraneSites` zero-knowledge E2EE contact forms
 * (`form[data-sorane-contact][data-sorane-contact-transport="sorane-send"]`).
 *
 * Bundled via `scripts/build-site-contact-bundle.mjs` into a self-contained,
 * CSP-strict ESM asset consumed by `soraneSites`.
 */

import {
  SITE_CONTACT_LIMITS,
  sealAndSubmitSiteContact,
} from '../protocol/site-contact-intake.js';

export { SITE_CONTACT_LIMITS, sealAndSubmitSiteContact };

function downloadReceiptJson(receipt, envelopeId) {
  const blob = new Blob([JSON.stringify(receipt, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `sorane-send-receipt-${String(envelopeId || 'l1').slice(0, 12)}.json`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function attachSoraneSendContactForms(root = document) {
  for (const form of root.querySelectorAll('form[data-sorane-contact][data-sorane-contact-transport="sorane-send"]')) {
    if (form.dataset.soraneSendBound === '1') continue;
    form.dataset.soraneSendBound = '1';

    const key = form.elements.namedItem('request_id');
    if (key) key.value = crypto.randomUUID();
    const status = form.querySelector('[data-sorane-contact-status]');
    const receiptWrap = form.querySelector('[data-sorane-contact-receipt]');
    const button = form.querySelector('button[type="submit"]');

    if (location.pathname.startsWith('/preview/')) {
      if (button) button.disabled = true;
      if (status) status.textContent = 'プレビューでは問い合わせを送信できません。';
      form.addEventListener('submit', (event) => event.preventDefault());
      continue;
    }

    let pending = false;
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (pending || !form.reportValidity()) return;
      const honeypot = form.elements.namedItem('website');
      if (honeypot && honeypot.value) {
        if (status) status.textContent = '送信を中止しました。';
        return;
      }

      pending = true;
      if (button) button.disabled = true;
      if (receiptWrap) receiptWrap.replaceChildren();
      if (status) status.textContent = 'ブラウザ内で耐量子暗号 (X-Wing / ML-DSA-65) により暗号化して送信しています…';

      try {
        const fd = new FormData(form);
        const fileInput = form.elements.namedItem('attachment');
        let attachment;
        if (fileInput && fileInput.files && fileInput.files[0]) {
          const file = fileInput.files[0];
          if (file.size > SITE_CONTACT_LIMITS.maxAttachmentBytes) {
            throw new Error(`添付ファイルは ${Math.floor(SITE_CONTACT_LIMITS.maxAttachmentBytes / 1024)} KiB 以下にしてください。`);
          }
          attachment = {
            filename: file.name,
            mimeType: file.type || 'application/octet-stream',
            bytes: new Uint8Array(await file.arrayBuffer()),
          };
        }

        const isLocal = ['localhost', '127.0.0.1'].includes(location.hostname);
        const target = {
          domain: form.dataset.sendDomain || location.hostname,
          ...(form.dataset.sendKeyHash ? { pinnedKeyHash: form.dataset.sendKeyHash } : {}),
          ...(form.dataset.sendDid ? { pinnedDid: form.dataset.sendDid } : {}),
          ...(form.dataset.sendDepartment ? { department: form.dataset.sendDepartment } : {}),
          ...(form.dataset.sendRelay ? { relayUrl: form.dataset.sendRelay } : {}),
          allowInsecureLocalhost: isLocal,
        };

        const customFetch = (url, init) => {
          const u = new URL(String(url));
          if (u.pathname === '/.well-known/sorane-send.json' && u.hostname === target.domain) {
            return fetch('/.well-known/sorane-send.json', { ...init, credentials: 'omit', redirect: 'error' });
          }
          return fetch(url, { ...init, credentials: 'omit', redirect: 'error' });
        };

        const res = await sealAndSubmitSiteContact(
          target,
          {
            name: String(fd.get('name') ?? ''),
            email: String(fd.get('email') ?? ''),
            subject: String(fd.get('subject') ?? ''),
            body: String(fd.get('body') ?? ''),
            consent: fd.get('consent') === 'yes',
            pageOrigin: location.origin,
            requestId: key ? key.value : undefined,
            ...(attachment ? { attachment } : {}),
          },
          { fetchImpl: customFetch },
        );

        form.reset();
        if (key) key.value = crypto.randomUUID();
        const draftStatus = form.querySelector('[data-webmcp-contact-status]');
        if (draftStatus) draftStatus.textContent = '';

        if (status) {
          status.textContent = `暗号化送信が完了しました。受付 ID (Envelope ID): ${res.envelopeId}`;
        }
        if (receiptWrap && res.submissionReceipt) {
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.textContent = 'L1 受付証明 (PQC Receipt JSON) を保存';
          btn.addEventListener('click', () => downloadReceiptJson(res.submissionReceipt, res.envelopeId));
          receiptWrap.appendChild(btn);
        }
      } catch (err) {
        if (status) {
          status.textContent = `暗号化送信に失敗しました（入力内容は残っています）: ${err instanceof Error ? err.message : String(err)}`;
        }
      } finally {
        pending = false;
        if (button) button.disabled = false;
      }
    });
  }
}

if (typeof document !== 'undefined') {
  attachSoraneSendContactForms(document);
}
