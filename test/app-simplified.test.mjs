// SPDX-License-Identifier: MIT OR Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';

test('Simplified /app/ enforces strict CSP, zero inline styles, focused 3-tab UI, and complete SW precaching', async () => {
  const html = await readFile(new URL('../site/app/index.html', import.meta.url), 'utf8');
  const appJs = await readFile(new URL('../site/app/app.js', import.meta.url), 'utf8');
  const swJs = await readFile(new URL('../site/app/sw.js', import.meta.url), 'utf8');
  const headers = await readFile(new URL('../dist/_headers', import.meta.url), 'utf8');

  // Strict CSP compliance: no inline styles in HTML or JS
  assert.equal(/style\s*=/.test(html), false, 'site/app/index.html must not contain inline style attributes');
  assert.equal(/\.style\./.test(appJs), false, 'site/app/app.js must not assign inline element.style properties');
  assert.match(headers, /\/app\/\*\n\s+Content-Security-Policy:/);
  assert.match(headers, /\/lab\/\*\n\s+Content-Security-Policy:/);

  // Focused 3-scenario, 3-tab product surface + Lab link
  assert.match(html, /data-start-preset="shelter"/);
  assert.match(html, /data-start-preset="application"/);
  assert.match(html, /data-start-preset="survey"/);
  assert.match(html, /id="tab-distribute"/);
  assert.match(html, /id="tab-responses"/);
  assert.match(html, /id="tab-manage"/);
  assert.match(html, /href="\.\.\/lab\/"/);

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
