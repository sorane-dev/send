// SPDX-License-Identifier: MIT OR Apache-2.0
/**
 * Browser entrypoint for `soraneSites` offline PQC receipt verifier pages
 * (`view: send-receipt-verifier`, `[data-sorane-send-receipt-verifier="true"]`).
 *
 * Bundled via `scripts/build-site-receipt-verifier-bundle.mjs` into a self-contained,
 * CSP-strict ESM asset consumed by `soraneSites` with zero network requests.
 */

import {
  computeBytesSha256Hex,
  normalizeReceiptInput,
  verifySiteReceiptEvidence,
} from '../protocol/site-receipt-verifier.js';

export { computeBytesSha256Hex, normalizeReceiptInput, verifySiteReceiptEvidence };

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === 'className') node.className = String(v);
    else if (k === 'textContent') node.textContent = String(v);
    else node.setAttribute(k, String(v));
  }
  for (const child of children) {
    if (child === null || child === undefined) continue;
    node.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
  }
  return node;
}

function triggerDownload(content, filename, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function renderResult(mount, res, ja) {
  mount.replaceChildren();
  const { report, bundle, bundleSha256, docHashCheck, orgBinding } = res;

  let badgeClass = 'srv-badge-fail';
  let badgeLabel = ja ? '検証失敗（FAIL）' : 'Verification failed (FAIL)';
  if (report.allThreeLayersVerified) {
    badgeClass = 'srv-badge-pass';
    badgeLabel = ja ? '3層すべて検証済み（PASS）' : 'All 3 layers verified (PASS)';
  } else if (report.valid) {
    badgeClass = 'srv-badge-partial';
    badgeLabel = ja ? '検証済み（単層・一部レイヤー）' : 'Verified (partial / single layer)';
  }

  const header = el('div', { className: 'srv-result-header' }, [
    el('span', { className: `srv-badge ${badgeClass}`, textContent: badgeLabel }),
    el('span', {
      className: 'srv-meta',
      textContent: `${ja ? 'プロファイル' : 'Profile'}: ${report.profile} / ${
        res.inputKind === 'receipt_bundle'
          ? (ja ? '3層証跡バンドル' : '3-layer receipt bundle')
          : (ja ? '単体受領証 VC' : 'Standalone receipt VC')
      }`,
    }),
  ]);

  const summaryTable = el('table', { className: 'srv-table' }, [
    el('tbody', {}, [
      el('tr', {}, [el('th', { textContent: 'Envelope ID' }), el('td', {}, [el('code', { textContent: bundle.envelope_id })])]),
      el('tr', {}, [
        el('th', { textContent: ja ? '証跡バンドル SHA-256' : 'Bundle SHA-256' }),
        el('td', {}, [el('code', { textContent: bundleSha256 })]),
      ]),
      el('tr', {}, [
        el('th', { textContent: ja ? '文書 SHA-256' : 'Document SHA-256' }),
        el('td', {}, [el('code', { textContent: bundle.doc_sha256 || '—' })]),
      ]),
      el('tr', {}, [
        el('th', { textContent: ja ? 'リレー発行者 DID' : 'Relay Issuer DID' }),
        el('td', {}, [el('code', { textContent: bundle.relay_issuer_did || '—' })]),
      ]),
      el('tr', {}, [
        el('th', { textContent: ja ? '受信者 DID' : 'Recipient DID' }),
        el('td', {}, [el('code', { textContent: bundle.recipient_did || '—' })]),
      ]),
      ...(docHashCheck
        ? [
            el('tr', {}, [
              el('th', { textContent: ja ? '原本ファイル照合' : 'Original Document Match' }),
              el('td', {}, [
                el('strong', {
                  className: docHashCheck.matched === true ? 'srv-ok' : docHashCheck.matched === false ? 'srv-ng' : '',
                  textContent:
                    docHashCheck.matched === true
                      ? (ja ? '一致 (PASS) ' : 'Matched (PASS) ')
                      : docHashCheck.matched === false
                        ? (ja ? '不一致 (FAIL) ' : 'Mismatch (FAIL) ')
                        : (ja ? '受領証に doc_sha256 未記載 ' : 'No doc_sha256 in receipt '),
                }),
                el('code', { textContent: docHashCheck.computedSha256 }),
              ]),
            ]),
          ]
        : []),
      ...(orgBinding.status !== 'unpinned'
        ? [
            el('tr', {}, [
              el('th', { textContent: ja ? '当サイト組織 DID 照合' : 'Site Organization DID Check' }),
              el('td', {}, [
                el('strong', {
                  className: orgBinding.status === 'matched' ? 'srv-ok' : 'srv-warn',
                  textContent:
                    orgBinding.status === 'matched'
                      ? (ja ? `当サイト公開鍵と一致 (${orgBinding.matchedRole})` : `Matches site DID (${orgBinding.matchedRole})`)
                      : (ja ? '当サイトの公開組織 DID とは別の受領証です' : 'Does not match this site organization DID'),
                }),
              ]),
            ]),
          ]
        : []),
    ]),
  ]);

  const layerRows = report.layers.map((layer) => {
    const state = layer.verified ? 'PASS' : layer.present ? 'FAIL' : (ja ? '未発行' : 'Absent');
    const stateClass = layer.verified ? 'srv-ok' : layer.present ? 'srv-ng' : 'srv-muted';
    const ts = layer.tsVerified
      ? `${layer.tsPinned
        ? (ja ? 'TSA検証済' : 'TSA verified')
        : (ja ? '時刻署名一致（TSA未ピン留め）' : 'Timestamp sig ok (TSA unpinned)')} (${layer.tsGenTime || ''})`
      : '—';
    const note = [
      layer.receiptLevel ? `level=${layer.receiptLevel}` : '',
      layer.docSha256 ? `doc=${layer.docSha256.slice(0, 14)}…` : '',
      layer.error || '',
    ]
      .filter(Boolean)
      .join(' / ');
    return el('tr', {}, [
      el('td', { textContent: layer.label }),
      el('td', {}, [el('strong', { className: stateClass, textContent: state })]),
      el('td', {}, [el('code', { textContent: layer.alg || '—' })]),
      el('td', { textContent: layer.validFrom || '—' }),
      el('td', { textContent: ts }),
      el('td', { textContent: note || '—' }),
    ]);
  });

  const layersTable = el('table', { className: 'srv-table' }, [
    el('thead', {}, [
      el('tr', {}, [
        el('th', { textContent: ja ? 'レイヤー' : 'Layer' }),
        el('th', { textContent: ja ? '状態' : 'Status' }),
        el('th', { textContent: ja ? '署名方式' : 'Algorithm' }),
        el('th', { textContent: ja ? '発行時刻' : 'Issued' }),
        el('th', { textContent: ja ? 'タイムスタンプ' : 'Timestamp' }),
        el('th', { textContent: ja ? '詳細' : 'Notes' }),
      ]),
    ]),
    el('tbody', {}, layerRows),
  ]);

  const shortId = String(bundle.envelope_id || 'receipt').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 16) || 'receipt';
  const btnMd = el('button', {
    type: 'button',
    className: 'srv-btn srv-btn-primary',
    textContent: ja ? 'soraneMark 送達証明書 (.md) を保存' : 'Download soraneMark Certificate (.md)',
  });
  btnMd.addEventListener('click', () => {
    triggerDownload(res.certificateMarkdown, `sorane-receipt-certificate-${shortId}.md`, 'text/markdown; charset=utf-8');
  });

  const btnHtml = el('button', {
    type: 'button',
    className: 'srv-btn',
    textContent: ja ? '印刷用証明書 (.html) を保存' : 'Download Printable Certificate (.html)',
  });
  btnHtml.addEventListener('click', () => {
    triggerDownload(res.printableHtml, `sorane-receipt-certificate-${shortId}.html`, 'text/html; charset=utf-8');
  });

  const actions = el('div', { className: 'srv-actions' }, [btnMd, btnHtml]);

  mount.appendChild(header);
  mount.appendChild(summaryTable);
  mount.appendChild(layersTable);
  mount.appendChild(actions);
  mount.hidden = false;
}

export function attachSendReceiptVerifiers(root = document) {
  for (const container of root.querySelectorAll('[data-sorane-send-receipt-verifier="true"]')) {
    if (container.dataset.srvBound === '1') continue;
    container.dataset.srvBound = '1';

    const ja = (container.dataset.lang || 'ja').toLowerCase() !== 'en';
    const dropzone = container.querySelector('[data-srv-dropzone]');
    const receiptInput = container.querySelector('[data-srv-receipt-input]');
    const docInput = container.querySelector('[data-srv-doc-input]');
    const profileSelect = container.querySelector('[data-srv-profile]');
    const statusEl = container.querySelector('[data-srv-status]');
    const resultEl = container.querySelector('[data-srv-result]');

    let currentReceiptText = null;
    let currentReceiptName = '';
    let currentDocBytes = undefined;
    let currentDocName = '';

    async function runVerification() {
      if (!currentReceiptText) return;
      if (statusEl) {
        statusEl.textContent = ja
          ? 'ブラウザ内で耐量子暗号 (ML-DSA-65 等) の署名をローカル検証しています…'
          : 'Verifying PQC receipt signatures locally in your browser…';
      }
      try {
        const res = await verifySiteReceiptEvidence(currentReceiptText, {
          profileName: profileSelect ? profileSelect.value : 'gov-pqc-2027',
          pinnedOrgDid: container.dataset.sendDid || undefined,
          expectedTsaDid: container.dataset.tsaDid || undefined,
          organization: container.dataset.siteTitle || undefined,
          originalDocBytes: currentDocBytes,
        });
        if (resultEl) renderResult(resultEl, res, ja);
        if (statusEl) {
          const docNote = currentDocName ? ` + ${currentDocName}` : '';
          statusEl.textContent = ja
            ? `検証完了（${currentReceiptName}${docNote}）`
            : `Verification finished (${currentReceiptName}${docNote})`;
        }
      } catch (err) {
        if (resultEl) {
          resultEl.replaceChildren();
          resultEl.hidden = true;
        }
        if (statusEl) {
          statusEl.textContent = `${ja ? '検証エラー' : 'Verification error'}: ${err instanceof Error ? err.message : String(err)}`;
        }
      }
    }

    async function loadReceiptFile(file) {
      if (!file) return;
      currentReceiptText = await file.text();
      currentReceiptName = file.name;
      await runVerification();
    }

    if (receiptInput) {
      receiptInput.addEventListener('change', async () => {
        if (receiptInput.files && receiptInput.files[0]) {
          await loadReceiptFile(receiptInput.files[0]);
        }
      });
    }

    if (docInput) {
      docInput.addEventListener('change', async () => {
        if (docInput.files && docInput.files[0]) {
          const file = docInput.files[0];
          currentDocBytes = new Uint8Array(await file.arrayBuffer());
          currentDocName = file.name;
        } else {
          currentDocBytes = undefined;
          currentDocName = '';
        }
        if (currentReceiptText) {
          await runVerification();
        } else if (statusEl && currentDocName) {
          statusEl.textContent = ja
            ? `原本ファイル読み込み済み（${currentDocName}）。続けて受領証 JSON を選択してください。`
            : `Loaded original document (${currentDocName}). Select a receipt JSON next.`;
        }
      });
    }

    if (profileSelect) {
      profileSelect.addEventListener('change', () => {
        if (currentReceiptText) void runVerification();
      });
    }

    if (dropzone) {
      dropzone.addEventListener('dragover', (event) => {
        event.preventDefault();
        dropzone.classList.add('srv-dragover');
      });
      dropzone.addEventListener('dragleave', () => {
        dropzone.classList.remove('srv-dragover');
      });
      dropzone.addEventListener('drop', async (event) => {
        event.preventDefault();
        dropzone.classList.remove('srv-dragover');
        const files = event.dataTransfer ? Array.from(event.dataTransfer.files) : [];
        const jsonFile = files.find((f) => f.name.toLowerCase().endsWith('.json') || f.type === 'application/json');
        const otherFile = files.find((f) => f !== jsonFile);
        if (otherFile) {
          currentDocBytes = new Uint8Array(await otherFile.arrayBuffer());
          currentDocName = otherFile.name;
        }
        if (jsonFile) {
          await loadReceiptFile(jsonFile);
        } else if (files[0]) {
          await loadReceiptFile(files[0]);
        }
      });
    }
  }
}

if (typeof document !== 'undefined') {
  attachSendReceiptVerifiers(document);
}
