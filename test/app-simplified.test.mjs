// SPDX-License-Identifier: MIT OR Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';

test('Simplified /app/ enforces strict CSP, zero inline styles, focused 3-tab UI, and complete SW precaching', async () => {
  const html = await readFile(new URL('../site/app/index.html', import.meta.url), 'utf8');
  const css = await readFile(new URL('../site/app/app.css', import.meta.url), 'utf8');
  const appJs = await readFile(new URL('../site/app/app.js', import.meta.url), 'utf8');
  const appModulesJs = (await Promise.all([
    readFile(new URL('../site/app/app.js', import.meta.url), 'utf8'),
    readFile(new URL('../site/app/attachments.js', import.meta.url), 'utf8'),
    readFile(new URL('../site/app/create-form.js', import.meta.url), 'utf8'),
    readFile(new URL('../site/app/responses-ui.js', import.meta.url), 'utf8'),
    readFile(new URL('../site/app/roster-merge.js', import.meta.url), 'utf8'),
    readFile(new URL('../site/app/shared-utils.js', import.meta.url), 'utf8'),
  ])).join('\n');
  const swJs = await readFile(new URL('../site/app/sw.js', import.meta.url), 'utf8');
  const headers = await readFile(new URL('../dist/_headers', import.meta.url), 'utf8');

  // Strict CSP compliance: no inline styles in HTML or JS
  assert.equal(/style\s*=/.test(html), false, 'site/app/index.html must not contain inline style attributes');
  assert.equal(/\.style\./.test(appModulesJs), false, 'site/app/*.js must not assign inline element.style properties');
  assert.match(headers, /\/app\/\*\n\s+Content-Security-Policy:[^\n]*img-src 'self' data: blob:/);
  assert.match(headers, /\/app\/\*\n\s+Content-Security-Policy:[^\n]*frame-src 'self' blob:/);
  assert.match(headers, /\/lab\/\*\n\s+Content-Security-Policy:/);

  // Focused 3-scenario, 3-tab product surface + Lab link
  assert.match(html, /data-start-preset="shelter"/);
  assert.match(html, /data-start-preset="application"/);
  assert.match(html, /data-start-preset="survey"/);
  assert.match(html, /id="tab-distribute"/);
  assert.match(html, /id="tab-responses"/);
  assert.match(html, /id="tab-manage"/);
  assert.match(html, /href="\.\.\/lab\/"/);

  // Print-ready A4 QR poster, thermal evacuee pass layouts, backup reminders & shift handoff
  assert.match(html, /id="ws-qr-print-header"/);
  assert.match(html, /id="ws-qr-print-footer"/);
  assert.match(html, /id="backup-reminder-banner"/);
  assert.match(html, /id="network-status-banner"/);
  assert.match(html, /id="btn-manage-export-delta"/);
  assert.match(html, /id="input-manage-merge"/);
  assert.match(html, /id="input-settings-merge"/);
  assert.match(html, /class="skip-link" href="#main-content"/);
  assert.match(html, /id="ws-filter-search"[^>]*aria-label=/);
  assert.doesNotMatch(html, /role="radiogroup"/);
  assert.match(html, /class="handoff-steps"/);
  assert.match(html, /data-pass-print-size="thermal-58"/);
  assert.match(css, /@media print[\s\S]*body\.printing-qr/);
  assert.match(css, /@media print[\s\S]*body\.printing-pass/);
  assert.match(css, /@media print[\s\S]*body\.printing-pass-thermal-80/);
  assert.match(css, /@media print[\s\S]*body\.printing-pass-thermal-58/);

  // Application review: safe inline image/PDF preview & correction/resubmission linking
  assert.match(html, /id="modal-entry-detail" class="modal modal-wide"/);
  assert.match(html, /id="detail-relation-box"/);
  assert.match(html, /id="detail-history"/);
  assert.match(appModulesJs, /assessAttachmentSafety/);
  assert.match(appModulesJs, /detectMagicFileType/);
  assert.match(appModulesJs, /function buildReviewIndex/);
  assert.match(appModulesJs, /storage_mode: blob/);

  // Field UX: friendly supply tracking, A4 printable list, mobile card layout, and auto-sync
  assert.match(html, /id="ws-list-print-header"/);
  assert.match(html, /id="ws-supply-progress"/);
  assert.match(html, /data-supply-preset="/);
  assert.match(html, /id="ws-last-sync"/);
  assert.match(css, /@media print[\s\S]*body\.printing-list/);
  assert.match(css, /@media \(max-width: 44rem\)/);
  assert.match(appModulesJs, /checkin_id:/);
  assert.match(appModulesJs, /recorded_at:/);
  assert.doesNotMatch(appModulesJs, /checkin_kind:/);

  // Continuous scan UX & 390px mobile modal scrolling
  assert.match(html, /id="ws-scan-feedback"/);
  assert.match(html, /id="ws-scan-supply-bar"/);
  assert.match(html, /id="ws-scan-sound"/);
  assert.match(html, /id="btn-ws-go-supply-scan"/);
  assert.match(appJs, /function playScanFeedbackTone/);
  assert.match(appJs, /readResponseQrImage\(file, \{ acceptPrefixes \}\)/);
  assert.match(css, /max-height:\s*calc\(100dvh/);

  // Complex lab features are kept out of the focused /app/ UI
  assert.doesNotMatch(html, /id="wallet-pane"/);
  assert.doesNotMatch(html, /id="ai-pane"/);
  assert.doesNotMatch(html, /id="modal-agents"/);

  // Verify every transitive local module imported by site/app/app.js is precached by site/app/sw.js
  const cachedAssets = new Set(
    [...swJs.matchAll(/'(\.[^']+)'/g)].map((m) => m[1]),
  );
  const visited = new Set();
  const queue = ['/app/app.js'];
  const importRe = /(?:from\s+|import\s*\(\s*|import\s+)['"](\.[^'"]+\.(?:js|mjs))['"]/g;
  while (queue.length > 0) {
    const pathname = queue.shift();
    if (visited.has(pathname)) continue;
    visited.add(pathname);
    const swRel = pathname.startsWith('/app/') ? `.${pathname.slice('/app'.length)}` : `..${pathname}`;
    assert.ok(cachedAssets.has(swRel), `site/app/sw.js ASSETS is missing transitive runtime module ${swRel}`);
    let diskRel;
    if (pathname.startsWith('/app/protocol/')) {
      diskRel = `../${pathname.slice('/app/'.length).replace(/\.js$/, '.ts')}`;
    } else if (pathname.startsWith('/app/')) {
      diskRel = `../site${pathname}`;
    } else if (pathname.startsWith('/spot/') && !pathname.startsWith('/spot/vendor/')) {
      diskRel = `../site${pathname}`;
    } else {
      continue;
    }
    const fileUrl = new URL(diskRel, import.meta.url);
    if (!existsSync(fileUrl)) continue;
    const src = await readFile(fileUrl, 'utf8');
    for (const match of src.matchAll(importRe)) {
      const resolved = new URL(match[1], `https://app.local${pathname}`).pathname;
      if (!visited.has(resolved)) queue.push(resolved);
    }
  }

  // Verify both /app/ and /lab/ built outputs exist
  assert.ok(existsSync(new URL('../dist/app/index.html', import.meta.url)));
  assert.ok(existsSync(new URL('../dist/app/app.js', import.meta.url)));
  assert.ok(existsSync(new URL('../dist/lab/index.html', import.meta.url)));
  assert.ok(existsSync(new URL('../dist/lab/app.js', import.meta.url)));
});

test('/spot/ enforces strict CSP, readable light-mode button contrast, stepper/receipt UI, and URLSearchParams fragment parsing', async () => {
  const html = await readFile(new URL('../site/spot/index.html', import.meta.url), 'utf8');
  const css = await readFile(new URL('../site/spot/spot.css', import.meta.url), 'utf8');
  const js = await readFile(new URL('../site/spot/spot.js', import.meta.url), 'utf8');

  // Strict CSP compliance: no inline styles in HTML or JS
  assert.equal(/style\s*=/.test(html), false, 'site/spot/index.html must not contain inline style attributes');
  assert.equal(/\.style\./.test(js), false, 'site/spot/spot.js must not assign inline element.style properties');

  // Unified 3-step indicator, receipt confirmation card, and collapsed Lab link
  assert.match(html, /id="spot-stepper"/);
  assert.match(html, /data-step="input"/);
  assert.match(html, /data-step="review"/);
  assert.match(html, /data-step="done"/);
  assert.match(html, /id="queue-receipt"/);
  assert.match(html, /id="queue-receipt-code"/);
  assert.match(html, /id="connect-organizer-details"/);
  assert.match(html, /id="connect-organizer-app" href="\.\.\/lab\/"/);

  // Readable contrast on light civic background and clean empty status handling
  assert.match(css, /\.button\.secondary\s*\{[^}]*color:\s*#172a49/);
  assert.match(css, /#status:empty\s*\{\s*display:\s*none;\s*\}/);

  // URLSearchParams-based fragment parsing so &recipient=... does not corrupt #invite=...
  assert.match(js, /new URLSearchParams\(location\.hash\.slice\(1\)\)/);
  assert.match(js, /new URLSearchParams\(hash\)/);
  assert.match(js, /entryId\s*=\s*prepared\.entryId/);
});

