// SPDX-License-Identifier: MIT OR Apache-2.0
// Full-Document Bunsen Mincho (文選明朝) Font Provider compatible with `@sorane/xml` & `sorane-font`.
//
// Design principle: Apply the resolved font family uniformly across the entire rendered
// document so base text and IVS / MJ+ / CJK Extension characters share consistent glyph metrics.
// Supports 4 resolution tiers:
//   1. User-loaded local font file (`.woff2` / `.ttf` / `.otf`) or embedded single-file font
//   2. Same-origin dynamic full-document + IVS subset API (`/api/font-subset`)
//   3. Same-origin static base-grouped WOFF2 chunk manifest with SHA-384 SRI checks
//   4. Pure offline OS-installed `local("Bunsen Mincho")` / `local("文選明朝")` / `local("IPAmjMincho")` fallback

export const BUNSEN_MINCHO_FAMILY = 'Bunsen Mincho';
export const BUNSEN_MINCHO_FONT_STACK =
  '"Bunsen Mincho", "文選明朝", "IPAmjMincho", "Hiragino Mincho ProN", "Yu Mincho", serif';
export const MAX_BUNSEN_FONT_BYTES = 24 * 1024 * 1024;
export const MAX_BUNSEN_CHUNKS_PER_DOCUMENT = 64;

export interface IvsSequenceEntry {
  text: string;
  code_id: string;
  base_hex: string;
  selector_hex: string | null;
  count: number;
}

export interface DocumentFontCoverage {
  total_chars: number;
  codepoints_numeric: number[];
  unique_codepoints_hex: string[];
  unique_variation_sequences: string[];
  unique_text: string;
  ivs_analysis: {
    total_occurrences: number;
    sequences: IvsSequenceEntry[];
  };
}

export interface BunsenFontChunk {
  id: string;
  url: string;
  unicode_range?: string;
  sha384?: string;
}

export interface BunsenChunkManifest {
  family?: string;
  chunks: BunsenFontChunk[];
}

export type BunsenFontMode =
  | 'local-file'
  | 'embedded'
  | 'dynamic-subset-proxy'
  | 'static-woff2-bundle'
  | 'system-local';

export interface ResolvedFontCssResult {
  mode: BunsenFontMode;
  family: string;
  coverage: DocumentFontCoverage;
  chunksLoaded: number;
  usesDataFont: boolean;
  css: string;
}

export type FontFetcher = (input: string, init?: RequestInit) => Promise<Response>;

export interface BunsenFontProviderOptions {
  family?: string;
  fontBundleUrl?: string;
  fontProxyUrl?: string;
  embeddedFontBase64?: string;
  embeddedFontFormat?: 'woff2' | 'ttf' | 'truetype' | 'otf' | 'opentype';
  baseHref?: string;
  fetcher?: FontFetcher;
  subtle?: SubtleCrypto;
}

export interface BunsenFontProvider {
  readonly family: string;
  mode(): BunsenFontMode;
  setLocalFontBytes(bytes: Uint8Array | ArrayBuffer, filename?: string): void;
  clearLocalFont(): void;
  resolveCssForHtml(html: string): Promise<ResolvedFontCssResult>;
}

const SANITIZED_FAMILY_RE = /["\\;\n\r{}<>]/g;

function isIvsCodePoint(cp: number): boolean {
  return cp >= 0xe0100 && cp <= 0xe01ef;
}

function isSvsCodePoint(cp: number): boolean {
  return cp >= 0xfe00 && cp <= 0xfe0f;
}

function isCjkExtensionOrCompat(cp: number): boolean {
  return (cp >= 0x20000 && cp <= 0x3ffff)
    || (cp >= 0xf900 && cp <= 0xfaff)
    || (cp >= 0x2f800 && cp <= 0x2fa1f);
}

function uint8ToBase64(bytes: Uint8Array): string {
  let binary = '';
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    const slice = bytes.subarray(i, Math.min(i + step, bytes.length));
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

function sanitizeFamilyName(raw?: string): string {
  const cleaned = String(raw || BUNSEN_MINCHO_FAMILY).replace(SANITIZED_FAMILY_RE, '').trim();
  return cleaned || BUNSEN_MINCHO_FAMILY;
}

function stripHtmlToVisibleText(html: string): string {
  if (!html) return '';
  return String(html)
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ' ')
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, ' ')
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&#x([0-9a-fA-F]{1,6});/g, (_, hex: string) => {
      const cp = Number.parseInt(hex, 16);
      return Number.isFinite(cp) && cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
    })
    .replace(/&#([0-9]{1,7});/g, (_, dec: string) => {
      const cp = Number.parseInt(dec, 10);
      return Number.isFinite(cp) && cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
    })
    .replaceAll('&amp;', '&')
    .replaceAll('&lt;', '<')
    .replaceAll('&gt;', '>')
    .replaceAll('&quot;', '"')
    .replaceAll('&apos;', "'")
    .replaceAll('&nbsp;', ' ');
}

function assertSameOriginUrl(rawUrl: string, baseHref: string): string {
  const base = new URL(baseHref);
  const resolved = new URL(rawUrl, base);
  if (resolved.origin !== base.origin || !/^https?:$/.test(resolved.protocol)) {
    throw new Error(`Cross-origin font URL blocked: ${resolved.href}`);
  }
  return resolved.href;
}

/**
 * Extracts full-document codepoints and IVS / SVS / CJK Extension / Compatibility ideograph
 * coverage from rendered HTML or plain text. Mirrors `sorane-dev/xml`'s font coverage extractor.
 */
export function extractDocumentFontCoverage(
  htmlOrText: string,
  options: { isHtml?: boolean } = {},
): DocumentFontCoverage {
  const isHtml = options.isHtml !== false;
  const text = isHtml ? stripHtmlToVisibleText(htmlOrText) : String(htmlOrText || '');
  const codepoints = new Set<number>();
  const variationSequences = new Set<string>();
  const ivsCounts = new Map<string, IvsSequenceEntry>();
  let totalChars = 0;

  const scalars = Array.from(text);
  for (let i = 0; i < scalars.length; i++) {
    const ch = scalars[i];
    const cp = ch.codePointAt(0);
    if (cp === undefined) continue;
    const next = scalars[i + 1];
    const nextCp = next ? next.codePointAt(0) : undefined;

    if (nextCp !== undefined && (isIvsCodePoint(nextCp) || isSvsCodePoint(nextCp))) {
      i += 1;
      totalChars += 1;
      codepoints.add(cp);
      const baseHex = cp.toString(16).toUpperCase().padStart(4, '0');
      const selHex = nextCp.toString(16).toUpperCase().padStart(4, '0');
      const seqId = `${baseHex}-${selHex}`;
      variationSequences.add(seqId);
      const entry = ivsCounts.get(seqId) ?? {
        text: ch + next,
        code_id: seqId,
        base_hex: baseHex,
        selector_hex: selHex,
        count: 0,
      };
      entry.count += 1;
      ivsCounts.set(seqId, entry);
      continue;
    }

    if (cp > 0x20 && !(cp >= 0x7f && cp <= 0x9f)) {
      totalChars += 1;
      codepoints.add(cp);
    }
    if (isCjkExtensionOrCompat(cp)) {
      const hex = cp.toString(16).toUpperCase().padStart(4, '0');
      const entry = ivsCounts.get(hex) ?? {
        text: ch,
        code_id: hex,
        base_hex: hex,
        selector_hex: null,
        count: 0,
      };
      entry.count += 1;
      ivsCounts.set(hex, entry);
    }
  }

  const sortedCodepoints = Array.from(codepoints).sort((a, b) => a - b);
  const uniqueCodepointsHex = sortedCodepoints.map((cp) => cp.toString(16).toUpperCase().padStart(4, '0'));
  const uniqueVariationSequences = Array.from(variationSequences).sort();

  let uniqueText = '';
  for (const cp of sortedCodepoints) uniqueText += String.fromCodePoint(cp);
  for (const seqId of uniqueVariationSequences) {
    const [b, s] = seqId.split('-');
    uniqueText += String.fromCodePoint(Number.parseInt(b, 16), Number.parseInt(s, 16));
  }

  const sequences = Array.from(ivsCounts.values()).sort((a, b) => a.code_id.localeCompare(b.code_id));
  const totalOccurrences = sequences.reduce((sum, item) => sum + item.count, 0);

  return {
    total_chars: totalChars,
    codepoints_numeric: sortedCodepoints,
    unique_codepoints_hex: uniqueCodepointsHex,
    unique_variation_sequences: uniqueVariationSequences,
    unique_text: uniqueText,
    ivs_analysis: {
      total_occurrences: totalOccurrences,
      sequences,
    },
  };
}

/** Parses a CSS `unicode-range` string into inclusive `[start, end]` numeric pairs. */
export function parseUnicodeRange(rangeStr: string): Array<[number, number]> {
  if (typeof rangeStr !== 'string' || !rangeStr.trim()) return [];
  const ranges: Array<[number, number]> = [];
  for (const part of rangeStr.split(',')) {
    const trimmed = part.trim().toUpperCase();
    if (!trimmed.startsWith('U+')) continue;
    const spec = trimmed.slice(2);
    if (spec.includes('-')) {
      const [lo, hi] = spec.split('-');
      const start = Number.parseInt(lo, 16);
      const end = Number.parseInt(hi, 16);
      if (Number.isFinite(start) && Number.isFinite(end) && start <= end) {
        ranges.push([start, end]);
      }
    } else if (spec.includes('?')) {
      const start = Number.parseInt(spec.replaceAll('?', '0'), 16);
      const end = Number.parseInt(spec.replaceAll('?', 'F'), 16);
      if (Number.isFinite(start) && Number.isFinite(end)) {
        ranges.push([start, end]);
      }
    } else {
      const cp = Number.parseInt(spec, 16);
      if (Number.isFinite(cp)) {
        ranges.push([cp, cp]);
      }
    }
  }
  return ranges;
}

/** Selects WOFF2 chunks covering the document's codepoints (bounded to prevent DoS). */
export function selectChunksForCoverage(
  manifest: BunsenChunkManifest,
  coverage: DocumentFontCoverage,
): BunsenFontChunk[] {
  if (!manifest || !Array.isArray(manifest.chunks) || coverage.codepoints_numeric.length === 0) {
    return [];
  }
  const selected: BunsenFontChunk[] = [];
  for (const chunk of manifest.chunks) {
    if (selected.length >= MAX_BUNSEN_CHUNKS_PER_DOCUMENT) break;
    if (!chunk?.url) continue;
    if (!chunk.unicode_range) {
      selected.push(chunk);
      continue;
    }
    const ranges = parseUnicodeRange(chunk.unicode_range);
    if (ranges.length === 0) continue;
    const hit = coverage.codepoints_numeric.some((cp) =>
      ranges.some(([lo, hi]) => cp >= lo && cp <= hi),
    );
    if (hit) selected.push(chunk);
  }
  return selected;
}

/** Verifies a chunk's SHA-384 Subresource Integrity digest (`sha384-<base64>`). */
export async function verifySha384Integrity(
  bytes: Uint8Array,
  expectedSri?: string,
  subtle: SubtleCrypto | undefined = globalThis.crypto?.subtle,
): Promise<void> {
  if (!expectedSri) return;
  if (!expectedSri.startsWith('sha384-')) {
    throw new Error(`Unsupported font chunk integrity algorithm: ${expectedSri.slice(0, 16)}`);
  }
  if (!subtle) {
    throw new Error('WebCrypto SubtleCrypto unavailable for SHA-384 verification');
  }
  const expectedB64 = expectedSri.slice('sha384-'.length).trim();
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = new Uint8Array(await subtle.digest('SHA-384', copy));
  const actualB64 = uint8ToBase64(digest);
  if (actualB64 !== expectedB64) {
    throw new Error('Font chunk SHA-384 integrity mismatch');
  }
}

/**
 * Builds unified full-document CSS applying `family` across all document text elements
 * so surrounding prose and IVS / MJ+ characters never suffer mixed-font mismatch.
 */
export function buildUnifiedDocumentFontCss(
  family: string = BUNSEN_MINCHO_FAMILY,
  fontFaceRules: readonly string[] = [],
): string {
  const safeFamily = sanitizeFamilyName(family);
  const stack = safeFamily === BUNSEN_MINCHO_FAMILY
    ? BUNSEN_MINCHO_FONT_STACK
    : `"${safeFamily}", ${BUNSEN_MINCHO_FONT_STACK}`;
  const faceBlock = fontFaceRules.length > 0 ? `${fontFaceRules.join('\n')}\n` : '';
  return `${faceBlock}body, table, th, td, div, p, span, li, dt, dd, a, caption, h1, h2, h3, h4, h5, h6 { font-family: ${stack} !important; }`;
}

/**
 * Injects Bunsen Mincho CSS into a sandboxed preview HTML document.
 * When `allowDataFontCsp` is true, narrowly upgrades `font-src 'none'` to `font-src data:`
 * while leaving `default-src 'none'`, `script-src 'none'`, and `connect-src 'none'` intact.
 */
export function injectFontCssIntoSandboxedHtml(
  html: string,
  fontCss: string,
  allowDataFontCsp = false,
): string {
  let out = String(html || '').replace(/<style\b[^>]*data-bunsen-font="true"[^>]*>[\s\S]*?<\/style>/gi, '');
  if (allowDataFontCsp) {
    out = out.replace(
      /(<meta\s+http-equiv="Content-Security-Policy"\s+content="[^"]*?)font-src\s+'none'([^"]*")/i,
      '$1font-src data:$2',
    );
  }
  const styleTag = `<style data-bunsen-font="true">${fontCss}</style>`;
  if (/<\/head>/i.test(out)) {
    return out.replace(/<\/head>/i, `${styleTag}</head>`);
  }
  return `${styleTag}${out}`;
}

function formatMime(fmt: string): { mime: string; cssFormat: string } {
  if (fmt === 'ttf' || fmt === 'truetype') return { mime: 'font/ttf', cssFormat: 'truetype' };
  if (fmt === 'otf' || fmt === 'opentype') return { mime: 'font/otf', cssFormat: 'opentype' };
  return { mime: 'font/woff2', cssFormat: 'woff2' };
}

/** Creates a 4-tier full-document Bunsen Mincho font provider compatible with `soraneXml`. */
export function createBunsenFontProvider(options: BunsenFontProviderOptions = {}): BunsenFontProvider {
  const family = sanitizeFamilyName(options.family);
  const fontBundleUrl = options.fontBundleUrl || '';
  const fontProxyUrl = options.fontProxyUrl || '';
  const embeddedBase64 = options.embeddedFontBase64 || '';
  const embeddedFormat = options.embeddedFontFormat || 'woff2';
  const baseHref = options.baseHref
    ?? (typeof window !== 'undefined' && window.location?.href ? window.location.href : 'https://localhost/');
  const fetcher = options.fetcher ?? (typeof fetch === 'function' ? fetch.bind(globalThis) : undefined);
  const subtle = options.subtle ?? globalThis.crypto?.subtle;

  let localFont: { base64: string; format: string; source: 'local-file' | 'embedded' } | null = embeddedBase64
    ? { base64: embeddedBase64, format: embeddedFormat, source: 'embedded' }
    : null;
  let manifestPromise: Promise<BunsenChunkManifest> | undefined;
  const chunkCache = new Map<string, string>();
  const subsetCache = new Map<string, string>();

  async function loadManifest(): Promise<BunsenChunkManifest> {
    if (!manifestPromise) {
      const href = assertSameOriginUrl(fontBundleUrl, baseHref);
      manifestPromise = fetcher!(href, {
        credentials: 'same-origin',
        headers: { Accept: 'application/json' },
      }).then((res) => {
        if (!res.ok) throw new Error(`Font bundle manifest HTTP ${res.status}`);
        return res.json() as Promise<BunsenChunkManifest>;
      });
    }
    return manifestPromise;
  }

  return {
    family,
    mode(): BunsenFontMode {
      if (localFont) return localFont.source;
      if (fontProxyUrl) return 'dynamic-subset-proxy';
      if (fontBundleUrl) return 'static-woff2-bundle';
      return 'system-local';
    },
    setLocalFontBytes(bytes: Uint8Array | ArrayBuffer, filename = 'custom.woff2'): void {
      const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
      if (u8.byteLength === 0 || u8.byteLength > MAX_BUNSEN_FONT_BYTES) {
        throw new Error(`Font file size out of bounds (${u8.byteLength} bytes)`);
      }
      const lower = String(filename).toLowerCase();
      const format = lower.endsWith('.ttf') ? 'ttf' : lower.endsWith('.otf') ? 'otf' : 'woff2';
      localFont = { base64: uint8ToBase64(u8), format, source: 'local-file' };
    },
    clearLocalFont(): void {
      localFont = embeddedBase64
        ? { base64: embeddedBase64, format: embeddedFormat, source: 'embedded' }
        : null;
    },
    async resolveCssForHtml(html: string): Promise<ResolvedFontCssResult> {
      const coverage = extractDocumentFontCoverage(html, { isHtml: true });

      // 1. User-loaded local font or explicitly embedded font (100% offline)
      if (localFont) {
        const { mime, cssFormat } = formatMime(localFont.format);
        const face = `@font-face { font-family: "${family}"; src: url("data:${mime};base64,${localFont.base64}") format("${cssFormat}"); font-display: swap; }`;
        return {
          mode: localFont.source,
          family,
          coverage,
          chunksLoaded: 1,
          usesDataFont: true,
          css: buildUnifiedDocumentFontCss(family, [face]),
        };
      }

      // 2. Same-origin dynamic subset API (`sorane-font` server cooperation)
      if (fontProxyUrl && fetcher && coverage.unique_codepoints_hex.length > 0) {
        const href = assertSameOriginUrl(fontProxyUrl, baseHref);
        const cacheKey = `${coverage.unique_codepoints_hex.join(',')}|${coverage.unique_variation_sequences.join(',')}`;
        let base64 = subsetCache.get(cacheKey);
        if (!base64) {
          const response = await fetcher(href, {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json', Accept: 'font/woff2, application/json' },
            body: JSON.stringify({
              family,
              scope: 'full_document',
              codepoints: coverage.unique_codepoints_hex,
              sequences: coverage.unique_variation_sequences,
            }),
          });
          if (!response.ok) {
            throw new Error(`Dynamic font subset proxy HTTP ${response.status}`);
          }
          const contentType = response.headers.get('content-type') || '';
          if (contentType.includes('application/json')) {
            const payload = (await response.json()) as { woff2_base64?: unknown };
            if (typeof payload.woff2_base64 !== 'string' || !payload.woff2_base64) {
              throw new Error('Font subset proxy returned empty woff2_base64');
            }
            base64 = payload.woff2_base64;
          } else {
            const bytes = new Uint8Array(await response.arrayBuffer());
            if (bytes.byteLength === 0 || bytes.byteLength > MAX_BUNSEN_FONT_BYTES) {
              throw new Error('Font subset response size out of bounds');
            }
            base64 = uint8ToBase64(bytes);
          }
          subsetCache.set(cacheKey, base64);
        }
        const face = `@font-face { font-family: "${family}"; src: url("data:font/woff2;base64,${base64}") format("woff2"); font-display: swap; }`;
        return {
          mode: 'dynamic-subset-proxy',
          family,
          coverage,
          chunksLoaded: 1,
          usesDataFont: true,
          css: buildUnifiedDocumentFontCss(family, [face]),
        };
      }

      // 3. Same-origin static base-grouped WOFF2 chunk bundle with SHA-384 verification
      if (fontBundleUrl && fetcher && coverage.unique_codepoints_hex.length > 0) {
        const manifest = await loadManifest();
        const targetFamily = sanitizeFamilyName(manifest.family || family);
        const needed = selectChunksForCoverage(manifest, coverage);
        const faceRules: string[] = [];
        for (const chunk of needed) {
          const chunkHref = assertSameOriginUrl(chunk.url, baseHref);
          let b64 = chunkCache.get(chunkHref);
          if (!b64) {
            const res = await fetcher(chunkHref, { credentials: 'same-origin' });
            if (!res.ok) throw new Error(`Font chunk HTTP ${res.status} (${chunk.id})`);
            const bytes = new Uint8Array(await res.arrayBuffer());
            if (bytes.byteLength === 0 || bytes.byteLength > MAX_BUNSEN_FONT_BYTES) {
              throw new Error(`Font chunk size out of bounds (${chunk.id})`);
            }
            await verifySha384Integrity(bytes, chunk.sha384, subtle);
            b64 = uint8ToBase64(bytes);
            chunkCache.set(chunkHref, b64);
          }
          const rangeDecl = chunk.unicode_range ? ` unicode-range: ${chunk.unicode_range};` : '';
          faceRules.push(
            `@font-face { font-family: "${targetFamily}"; src: url("data:font/woff2;base64,${b64}") format("woff2"); font-display: swap;${rangeDecl} }`,
          );
        }
        return {
          mode: 'static-woff2-bundle',
          family: targetFamily,
          coverage,
          chunksLoaded: faceRules.length,
          usesDataFont: faceRules.length > 0,
          css: buildUnifiedDocumentFontCss(targetFamily, faceRules),
        };
      }

      // 4. Pure offline OS-installed fallback (Bunsen Mincho / 文選明朝 / IPAmjMincho)
      return {
        mode: 'system-local',
        family,
        coverage,
        chunksLoaded: 0,
        usesDataFont: false,
        css: buildUnifiedDocumentFontCss(family, []),
      };
    },
  };
}
