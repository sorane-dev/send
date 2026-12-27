// SPDX-License-Identifier: MIT OR Apache-2.0
// Unit tests for soraneXml-compatible Bunsen Mincho (文選明朝) 4-tier full-document font provider.

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';

import { buildSandboxedPreviewDocument } from '../protocol/attachment-preview.js';
import {
  BUNSEN_MINCHO_FAMILY,
  MAX_BUNSEN_FONT_BYTES,
  buildUnifiedDocumentFontCss,
  createBunsenFontProvider,
  extractDocumentFontCoverage,
  injectFontCssIntoSandboxedHtml,
  parseUnicodeRange,
  selectChunksForCoverage,
  verifySha384Integrity,
} from '../protocol/bunsen-font.js';

function sriSha384(bytes) {
  return `sha384-${createHash('sha384').update(bytes).digest('base64')}`;
}

test('extractDocumentFontCoverage detects IVS, SVS, CJK Ext B, and strips HTML noise', () => {
  const html = [
    '<!doctype html><html><head><style>body{color:red}</style><script>const x="隠";</script></head>',
    '<body><!-- コメント -->',
    '<p>葛\u{E0102}飾区 辻\u{E0103} 葛\u{E0102} 𠮷田 髙橋 &#x908A; &amp; &lt;ok&gt; &#65;</p>',
    '<p>異体字SVS: 葛\uFE00</p>',
    '</body></html>',
  ].join('');

  const cov = extractDocumentFontCoverage(html, { isHtml: true });
  assert.ok(cov.unique_variation_sequences.includes('845B-E0102'));
  assert.ok(cov.unique_variation_sequences.includes('8FBB-E0103'));
  assert.ok(cov.unique_variation_sequences.includes('845B-FE00'));
  assert.ok(cov.unique_codepoints_hex.includes('20BB7')); // 𠮷
  assert.ok(cov.unique_codepoints_hex.includes('908A'));  // 邊 from hex entity
  assert.ok(cov.unique_codepoints_hex.includes('0041'));  // 'A' from dec entity
  assert.ok(!cov.unique_text.includes('隠')); // stripped <script>
  assert.ok(cov.ivs_analysis.total_occurrences >= 5);
  assert.equal(cov.ivs_analysis.sequences.find((s) => s.code_id === '845B-E0102')?.count, 2);

  // Plain text mode preserves angle brackets
  const plain = extractDocumentFontCoverage('<a>𠮷', { isHtml: false });
  assert.ok(plain.unique_codepoints_hex.includes('003C'));
  assert.ok(plain.unique_codepoints_hex.includes('20BB7'));
  assert.equal(extractDocumentFontCoverage('', { isHtml: true }).total_chars, 0);
});

test('parseUnicodeRange and selectChunksForCoverage handle singles, ranges, wildcards, and caps', () => {
  assert.deepEqual(parseUnicodeRange('U+0020-007E, U+4E??, U+8FBA, bad'), [
    [0x0020, 0x007e],
    [0x4e00, 0x4eff],
    [0x8fba, 0x8fba],
  ]);
  assert.deepEqual(parseUnicodeRange(''), []);

  const cov = extractDocumentFontCoverage('葛\u{E0102} A', { isHtml: false });
  const manifest = {
    family: 'Bunsen Mincho',
    chunks: [
      { id: 'ascii', url: '/fonts/ascii.woff2', unicode_range: 'U+0020-007E' },
      { id: 'cjk-miss', url: '/fonts/miss.woff2', unicode_range: 'U+9900-99FF' },
      { id: 'cjk-hit', url: '/fonts/kuzu.woff2', unicode_range: 'U+8400-84FF' },
      { id: 'no-range', url: '/fonts/all.woff2' },
      { id: 'empty-url', url: '' },
      { id: 'bad-range', url: '/fonts/bad.woff2', unicode_range: 'invalid' },
    ],
  };
  const selected = selectChunksForCoverage(manifest, cov);
  assert.deepEqual(selected.map((c) => c.id), ['ascii', 'cjk-hit', 'no-range']);
  assert.deepEqual(selectChunksForCoverage({ chunks: [] }, cov), []);
});

test('verifySha384Integrity passes valid digest and rejects mismatch or bad algorithm', async () => {
  const sample = new Uint8Array([0x77, 0x4f, 0x46, 0x32, 0x01, 0x02]);
  await assert.doesNotReject(verifySha384Integrity(sample));
  await assert.doesNotReject(verifySha384Integrity(sample, sriSha384(sample)));
  await assert.rejects(verifySha384Integrity(sample, sriSha384(new Uint8Array([9]))), /mismatch/);
  await assert.rejects(verifySha384Integrity(sample, 'sha256-abc'), /Unsupported/);
  await assert.rejects(verifySha384Integrity(sample, sriSha384(sample), null), /unavailable/);
});

test('createBunsenFontProvider covers local, embedded, dynamic proxy, static chunks, and fallback', async () => {
  const html = '<html><head><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; font-src \'none\'; script-src \'none\'; connect-src \'none\';"></head><body>葛\u{E0102}飾区</body></html>';
  const fakeFont = new Uint8Array([0x77, 0x4f, 0x46, 0x32, 0xaa, 0xbb]);

  // 1) System-local fallback
  const sysProvider = createBunsenFontProvider();
  assert.equal(sysProvider.family, BUNSEN_MINCHO_FAMILY);
  assert.equal(sysProvider.mode(), 'system-local');
  const sysRes = await sysProvider.resolveCssForHtml(html);
  assert.equal(sysRes.mode, 'system-local');
  assert.equal(sysRes.usesDataFont, false);
  assert.equal(sysRes.chunksLoaded, 0);

  // 2) Embedded & local file modes
  const embProvider = createBunsenFontProvider({
    embeddedFontBase64: Buffer.from(fakeFont).toString('base64'),
    embeddedFontFormat: 'woff2',
  });
  assert.equal(embProvider.mode(), 'embedded');
  const embRes = await embProvider.resolveCssForHtml(html);
  assert.equal(embRes.usesDataFont, true);
  assert.ok(embRes.css.includes('data:font/woff2;base64,'));

  embProvider.setLocalFontBytes(fakeFont, 'custom.ttf');
  assert.equal(embProvider.mode(), 'local-file');
  const ttfRes = await embProvider.resolveCssForHtml(html);
  assert.ok(ttfRes.css.includes('data:font/ttf;base64,'));
  embProvider.setLocalFontBytes(fakeFont.buffer, 'custom.otf');
  assert.ok((await embProvider.resolveCssForHtml(html)).css.includes('data:font/otf;base64,'));
  assert.throws(() => embProvider.setLocalFontBytes(new Uint8Array(0), 'empty.woff2'), /out of bounds/);
  assert.throws(() => embProvider.setLocalFontBytes(new Uint8Array(MAX_BUNSEN_FONT_BYTES + 1), 'big.woff2'), /out of bounds/);

  embProvider.clearLocalFont();
  assert.equal(embProvider.mode(), 'embedded');

  // 3) Dynamic subset proxy mode (binary + JSON + caching + errors + cross-origin block)
  let proxyCalls = 0;
  const proxyProvider = createBunsenFontProvider({
    fontProxyUrl: '/api/font-subset',
    baseHref: 'https://send.example.jp/app/',
    fetcher: async (url, init) => {
      proxyCalls++;
      assert.equal(url, 'https://send.example.jp/api/font-subset');
      assert.equal(init.method, 'POST');
      const body = JSON.parse(init.body);
      assert.equal(body.scope, 'full_document');
      assert.ok(body.sequences.includes('845B-E0102'));
      return new Response(fakeFont, { status: 200, headers: { 'content-type': 'font/woff2' } });
    },
  });
  assert.equal(proxyProvider.mode(), 'dynamic-subset-proxy');
  const pRes1 = await proxyProvider.resolveCssForHtml(html);
  const pRes2 = await proxyProvider.resolveCssForHtml(html);
  assert.equal(proxyCalls, 1); // cached
  assert.equal(pRes1.css, pRes2.css);

  const jsonProxyProvider = createBunsenFontProvider({
    fontProxyUrl: '/api/font-subset',
    baseHref: 'https://send.example.jp/app/',
    fetcher: async () => new Response(JSON.stringify({ woff2_base64: Buffer.from(fakeFont).toString('base64') }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    }),
  });
  assert.equal((await jsonProxyProvider.resolveCssForHtml(html)).usesDataFont, true);

  const badJsonProxy = createBunsenFontProvider({
    fontProxyUrl: '/api/font-subset',
    baseHref: 'https://send.example.jp/app/',
    fetcher: async () => new Response(JSON.stringify({ woff2_base64: '' }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    }),
  });
  await assert.rejects(badJsonProxy.resolveCssForHtml(html), /empty woff2_base64/);

  const errProxy = createBunsenFontProvider({
    fontProxyUrl: '/api/font-subset',
    baseHref: 'https://send.example.jp/app/',
    fetcher: async () => new Response('err', { status: 503 }),
  });
  await assert.rejects(errProxy.resolveCssForHtml(html), /HTTP 503/);

  const crossOriginProxy = createBunsenFontProvider({
    fontProxyUrl: 'https://evil.example/api/font-subset',
    baseHref: 'https://send.example.jp/app/',
    fetcher: async () => new Response(fakeFont, { status: 200 }),
  });
  await assert.rejects(crossOriginProxy.resolveCssForHtml(html), /Cross-origin font URL blocked/);

  // 4) Static WOFF2 chunk bundle mode with SHA-384 verification & caching
  let chunkFetches = 0;
  const manifest = {
    family: 'Bunsen Mincho',
    chunks: [
      { id: 'c1', url: '/fonts/c1.woff2', unicode_range: 'U+8400-84FF', sha384: sriSha384(fakeFont) },
    ],
  };
  const bundleProvider = createBunsenFontProvider({
    fontBundleUrl: '/fonts/bunsen-manifest.json',
    baseHref: 'https://send.example.jp/app/',
    fetcher: async (url) => {
      if (url.endsWith('.json')) {
        return new Response(JSON.stringify(manifest), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      chunkFetches++;
      return new Response(fakeFont, { status: 200, headers: { 'content-type': 'font/woff2' } });
    },
  });
  assert.equal(bundleProvider.mode(), 'static-woff2-bundle');
  const bRes1 = await bundleProvider.resolveCssForHtml(html);
  const bRes2 = await bundleProvider.resolveCssForHtml(html);
  assert.equal(chunkFetches, 1); // cached
  assert.equal(bRes1.chunksLoaded, 1);
  assert.ok(bRes2.css.includes('unicode-range: U+8400-84FF;'));

  const badSriBundle = createBunsenFontProvider({
    fontBundleUrl: '/fonts/bunsen-manifest.json',
    baseHref: 'https://send.example.jp/app/',
    fetcher: async (url) => {
      if (url.endsWith('.json')) {
        return new Response(JSON.stringify({
          chunks: [{ id: 'bad', url: '/fonts/bad.woff2', sha384: sriSha384(new Uint8Array([1])) }],
        }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      return new Response(fakeFont, { status: 200 });
    },
  });
  await assert.rejects(badSriBundle.resolveCssForHtml(html), /SHA-384 integrity mismatch/);
});

test('injectFontCssIntoSandboxedHtml and buildSandboxedPreviewDocument preserve strict CSP', () => {
  const css = buildUnifiedDocumentFontCss('Bunsen Mincho', ['@font-face { font-family: "Bunsen Mincho"; src: url("data:font/woff2;base64,AAAA") format("woff2"); }']);
  const defaultDoc = buildSandboxedPreviewDocument('<p>葛\u{E0102}飾</p>', { title: 'Test' });
  assert.ok(defaultDoc.includes("font-src 'none'"));
  assert.ok(!defaultDoc.includes('data-bunsen-font'));

  const withFont = buildSandboxedPreviewDocument('<p>葛\u{E0102}飾</p>', {
    title: 'Test',
    fontCss: css,
    allowDataFontCsp: true,
  });
  assert.ok(withFont.includes('font-src data:'));
  assert.ok(withFont.includes("script-src 'none'"));
  assert.ok(withFont.includes("connect-src 'none'"));
  assert.ok(withFont.includes('data-bunsen-font="true"'));

  // Re-injecting replaces previous style block cleanly
  const reinjected = injectFontCssIntoSandboxedHtml(withFont, buildUnifiedDocumentFontCss('Custom Mincho'), false);
  assert.equal((reinjected.match(/data-bunsen-font="true"/g) || []).length, 1);
  assert.ok(reinjected.includes('"Custom Mincho"'));
  // Fallback when no </head>
  assert.ok(injectFontCssIntoSandboxedHtml('<p>hi</p>', css, false).startsWith('<style data-bunsen-font="true">'));
});
