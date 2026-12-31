// SPDX-License-Identifier: MIT OR Apache-2.0
// Strict-CSP safe Markdown renderer for `/app/guide/` chat bubbles.
// Uses lazy-loaded `@sorane/mark` Wasm (`core` + `diagrams` + `sorane-mark.css`)
// with an allowlist DOM sanitizer (zero innerHTML, zero inline styles, zero script/XSS sinks)
// and a synchronous pure-DOM fallback while Wasm initializes or when offline/unstaged.

import { safeExternalHttpUrl } from '/app/protocol/knowledge-pack.js';

const MARK_LOADER_URL = '/app/wasm/mark/loader.mjs';
const MARK_CSS_URL = '/app/wasm/mark/sorane-mark.css';
const MARK_OPTIONS_JSON = JSON.stringify({ allow_safe_html: false, highlight_code: true });

const SVG_NS = 'http://www.w3.org/2000/svg';
const MATH_NS = 'http://www.w3.org/1998/Math/MathML';
const SAFE_FRAGMENT_RE = /^#[A-Za-z0-9._:-]+$/;
const SAFE_SVG_DATA_IMG_RE = /^data:image\/svg\+xml;base64,[A-Za-z0-9+/=]+$/;
const UNSAFE_CSS_URL_RE = /url\(\s*['"]?(?!#[A-Za-z0-9._:-]+['"]?\s*\))/i;

const ALLOWED_HTML_TAGS = new Set([
  'a', 'abbr', 'aside', 'b', 'blockquote', 'br', 'caption', 'cite', 'code', 'col', 'colgroup',
  'dd', 'del', 'details', 'div', 'dl', 'dt', 'em', 'figcaption', 'figure', 'h1', 'h2', 'h3',
  'h4', 'h5', 'h6', 'hr', 'i', 'img', 'ins', 'kbd', 'li', 'mark', 'ol', 'p', 'pre', 'q', 'rp', 'rt',
  'ruby', 's', 'samp', 'section', 'small', 'span', 'strong', 'sub', 'summary', 'sup', 'table',
  'tbody', 'td', 'tfoot', 'th', 'thead', 'time', 'tr', 'u', 'ul', 'var', 'wbr',
]);

const ALLOWED_SVG_TAGS = new Set([
  'svg', 'g', 'path', 'rect', 'circle', 'ellipse', 'line', 'polyline', 'polygon',
  'text', 'tspan', 'title', 'desc', 'defs', 'marker', 'clippath', 'lineargradient',
  'radialgradient', 'stop', 'pattern', 'use',
]);

const ALLOWED_MATH_TAGS = new Set([
  'math', 'mi', 'mn', 'mo', 'ms', 'mtext', 'mspace', 'mrow', 'mfrac', 'msqrt', 'mroot',
  'msub', 'msup', 'msubsup', 'munder', 'mover', 'munderover', 'mtable', 'mtr', 'mtd',
  'semantics', 'annotation',
]);

const BLOCKED_SUBTREE_TAGS = new Set([
  'script', 'style', 'iframe', 'object', 'embed', 'foreignobject', 'form', 'input',
  'button', 'textarea', 'select', 'meta', 'link', 'base', 'noscript', 'template',
  'animate', 'animatetransform', 'set',
]);

const ALLOWED_HTML_ATTRS = new Set([
  'class', 'id', 'role', 'title', 'lang', 'dir', 'open', 'colspan', 'rowspan', 'scope',
  'start', 'reversed', 'datetime', 'href', 'target', 'rel', 'alt', 'width', 'height',
  'loading', 'decoding',
]);

const ALLOWED_SVG_ATTRS = new Set([
  'class', 'id', 'role', 'aria-label', 'aria-hidden', 'xmlns', 'viewbox', 'width', 'height',
  'preserveaspectratio', 'x', 'y', 'x1', 'y1', 'x2', 'y2', 'cx', 'cy', 'r', 'rx', 'ry',
  'd', 'points', 'transform', 'fill', 'fill-opacity', 'fill-rule', 'stroke', 'stroke-width',
  'stroke-opacity', 'stroke-dasharray', 'stroke-dashoffset', 'stroke-linecap',
  'stroke-linejoin', 'opacity', 'font-family', 'font-size', 'font-weight', 'font-style',
  'text-anchor', 'dominant-baseline', 'alignment-baseline', 'dx', 'dy', 'letter-spacing',
  'marker-start', 'marker-mid', 'marker-end', 'markerwidth', 'markerheight',
  'refx', 'refy', 'orient', 'markerunits', 'clip-path', 'clippathunits',
  'offset', 'stop-color', 'stop-opacity', 'gradientunits', 'gradienttransform',
  'fx', 'fy', 'spreadmethod', 'href', 'xlink:href', 'patternunits', 'patterncontentunits',
  'patterntransform',
]);

const ALLOWED_MATH_ATTRS = new Set([
  'display', 'xmlns', 'mathvariant', 'mathsize', 'stretchy', 'fence', 'separator',
  'lspace', 'rspace', 'accent', 'accentunder', 'encoding', 'columnalign', 'rowalign',
  'columnspacing', 'rowspacing', 'linethickness', 'scriptlevel',
]);

const SVG_ATTR_CANONICAL = new Map([
  ['viewbox', 'viewBox'],
  ['preserveaspectratio', 'preserveAspectRatio'],
  ['markerwidth', 'markerWidth'],
  ['markerheight', 'markerHeight'],
  ['refx', 'refX'],
  ['refy', 'refY'],
  ['markerunits', 'markerUnits'],
  ['clippathunits', 'clipPathUnits'],
  ['gradientunits', 'gradientUnits'],
  ['gradienttransform', 'gradientTransform'],
  ['spreadmethod', 'spreadMethod'],
  ['patternunits', 'patternUnits'],
  ['patterncontentunits', 'patternContentUnits'],
  ['patterntransform', 'patternTransform'],
]);

const SVG_TAG_CANONICAL = new Map([
  ['clippath', 'clipPath'],
  ['lineargradient', 'linearGradient'],
  ['radialgradient', 'radialGradient'],
]);

const ALLOWED_DATA_ATTR_RE = /^data-(?:callout|lang|language|code-lang|theme|fence|mermaid|d2|chart|diagram|title|step|tab)$/;

/** @type {Promise<any> | null} */
let markLoaderPromise = null;
let markCssInjected = false;
/** @type {WeakMap<Element, number>} */
const renderSeqs = new WeakMap();

/**
 * Ensures `/app/wasm/mark/sorane-mark.css` is linked once under Strict CSP `style-src 'self'`.
 * @param {Document} doc
 */
function ensureMarkStylesheet(doc) {
  if (markCssInjected || !doc.head) return;
  const existing = doc.head.querySelector(`link[rel="stylesheet"][href="${MARK_CSS_URL}"]`);
  if (existing) {
    markCssInjected = true;
    return;
  }
  const link = doc.createElement('link');
  link.rel = 'stylesheet';
  link.href = MARK_CSS_URL;
  doc.head.append(link);
  markCssInjected = true;
}

/**
 * Lazily imports `@sorane/mark` Wasm loader once.
 * @returns {Promise<any>}
 */
function loadMarkWasm() {
  if (!markLoaderPromise) {
    markLoaderPromise = import(MARK_LOADER_URL).catch((err) => {
      // Allow retry if transient network issue clears later.
      markLoaderPromise = null;
      throw err;
    });
  }
  return markLoaderPromise;
}

/**
 * @param {Element} src
 * @param {Element} dst
 * @param {'html' | 'svg' | 'math'} mode
 */
function copySafeAttributes(src, dst, mode) {
  const allow = mode === 'svg' ? ALLOWED_SVG_ATTRS : mode === 'math' ? ALLOWED_MATH_ATTRS : ALLOWED_HTML_ATTRS;
  for (const attr of Array.from(src.attributes)) {
    const rawName = attr.name;
    const lower = rawName.toLowerCase();
    const val = attr.value;

    // Hard bans: event handlers, inline style, srcdoc.
    if (lower.startsWith('on') || lower === 'style' || lower === 'srcdoc') continue;

    if (mode === 'html' && lower === 'href') {
      const trimmed = val.trim();
      if (SAFE_FRAGMENT_RE.test(trimmed)) {
        dst.setAttribute('href', trimmed);
      } else {
        const safe = safeExternalHttpUrl(trimmed);
        if (safe) {
          dst.setAttribute('href', safe);
          dst.setAttribute('target', '_blank');
          dst.setAttribute('rel', 'noopener noreferrer');
        }
      }
      continue;
    }

    if (mode === 'html' && (lower === 'target' || lower === 'rel')) {
      // Controlled solely by the href validator above.
      continue;
    }

    if (mode === 'svg' && (lower === 'href' || lower === 'xlink:href')) {
      const trimmed = val.trim();
      if (SAFE_FRAGMENT_RE.test(trimmed)) {
        dst.setAttribute('href', trimmed);
      }
      continue;
    }

    if (mode === 'svg' && UNSAFE_CSS_URL_RE.test(val)) {
      continue;
    }

    if (lower.startsWith('aria-') || ALLOWED_DATA_ATTR_RE.test(lower) || allow.has(lower)) {
      const outName = mode === 'svg' ? (SVG_ATTR_CANONICAL.get(lower) ?? rawName) : lower;
      dst.setAttribute(outName, val);
    }
  }
}

/**
 * Recursively clones allowlisted nodes from an inert DOMParser tree into `doc`.
 * @param {Node} node
 * @param {Document} doc
 * @param {'html' | 'svg' | 'math'} mode
 * @returns {Node | null}
 */
function sanitizeNode(node, doc, mode) {
  if (node.nodeType === 3) {
    return doc.createTextNode(node.nodeValue ?? '');
  }
  if (node.nodeType !== 1) return null;

  const el = /** @type {Element} */ (node);
  const tag = el.localName.toLowerCase();
  if (BLOCKED_SUBTREE_TAGS.has(tag)) return null;

  /** @type {'html' | 'svg' | 'math'} */
  let nextMode = mode;
  /** @type {Element | null} */
  let cloned = null;

  if (mode === 'svg' || tag === 'svg') {
    if (!ALLOWED_SVG_TAGS.has(tag)) {
      // Unwrap disallowed wrapper without dropping safe inner text.
      const frag = doc.createDocumentFragment();
      for (const child of Array.from(el.childNodes)) {
        const clean = sanitizeNode(child, doc, mode);
        if (clean) frag.append(clean);
      }
      return frag;
    }
    nextMode = 'svg';
    cloned = doc.createElementNS(SVG_NS, SVG_TAG_CANONICAL.get(tag) ?? tag);
  } else if (mode === 'math' || tag === 'math') {
    if (!ALLOWED_MATH_TAGS.has(tag)) {
      return null;
    }
    nextMode = 'math';
    cloned = doc.createElementNS(MATH_NS, tag);
  } else if (ALLOWED_HTML_TAGS.has(tag)) {
    if (tag === 'img') {
      const src = (el.getAttribute('src') ?? '').trim();
      if (!SAFE_SVG_DATA_IMG_RE.test(src)) {
        return null;
      }
      const img = doc.createElement('img');
      img.setAttribute('src', src);
      copySafeAttributes(el, img, 'html');
      return img;
    }
    nextMode = 'html';
    cloned = doc.createElement(tag);
  } else {
    // Unknown container element: unwrap its safe children only.
    const frag = doc.createDocumentFragment();
    for (const child of Array.from(el.childNodes)) {
      const clean = sanitizeNode(child, doc, 'html');
      if (clean) frag.append(clean);
    }
    return frag;
  }

  copySafeAttributes(el, cloned, nextMode);
  for (const child of Array.from(el.childNodes)) {
    const clean = sanitizeNode(child, doc, nextMode);
    if (clean) cloned.append(clean);
  }
  return cloned;
}

/**
 * Sanitizes HTML produced by `@sorane/mark` into a safe `DocumentFragment` without `innerHTML`.
 * @param {string} html
 * @param {Document} [doc]
 * @returns {DocumentFragment}
 */
export function sanitizeHtmlToFragment(html, doc = document) {
  const frag = doc.createDocumentFragment();
  if (!html) return frag;
  const parser = new DOMParser();
  const parsed = parser.parseFromString(String(html), 'text/html');
  for (const child of Array.from(parsed.body.childNodes)) {
    const clean = sanitizeNode(child, doc, 'html');
    if (clean) frag.append(clean);
  }
  return frag;
}

/**
 * Appends inline Markdown nodes (`**bold**`, `*italic*`, `` `code` ``, `[label](https://...)`)
 * purely via DOM APIs so fallback rendering never flashes literal `**` or HTML sinks.
 * @param {Node} parent
 * @param {string} text
 * @param {Document} doc
 */
function appendInlineFallback(parent, text, doc) {
  const pattern = /(\*\*([^*\n]+?)\*\*|\*([^*\n]+?)\*|`([^`\n]+?)`|\[([^\]\n]+)\]\(([^)\s]+)\))/g;
  let cursor = 0;
  let match;
  while ((match = pattern.exec(text)) !== null) {
    if (match.index > cursor) {
      parent.appendChild(doc.createTextNode(text.slice(cursor, match.index)));
    }
    if (match[2] !== undefined) {
      const strong = doc.createElement('strong');
      appendInlineFallback(strong, match[2], doc);
      parent.appendChild(strong);
    } else if (match[3] !== undefined) {
      const em = doc.createElement('em');
      appendInlineFallback(em, match[3], doc);
      parent.appendChild(em);
    } else if (match[4] !== undefined) {
      const code = doc.createElement('code');
      code.textContent = match[4];
      parent.appendChild(code);
    } else if (match[5] !== undefined && match[6] !== undefined) {
      const safe = safeExternalHttpUrl(match[6]);
      if (safe) {
        const a = doc.createElement('a');
        a.setAttribute('href', safe);
        a.setAttribute('target', '_blank');
        a.setAttribute('rel', 'noopener noreferrer');
        a.textContent = match[5];
        parent.appendChild(a);
      } else {
        parent.appendChild(doc.createTextNode(match[5]));
      }
    }
    cursor = pattern.lastIndex;
  }
  if (cursor < text.length) {
    parent.appendChild(doc.createTextNode(text.slice(cursor)));
  }
}

/**
 * Pure-DOM synchronous Markdown fallback supporting paragraphs, headings, lists,
 * blockquotes, fenced code blocks, GFM tables, and inline emphasis/code/links.
 * @param {string} markdown
 * @param {Document} [doc]
 * @returns {DocumentFragment}
 */
export function renderFallbackMarkdownFragment(markdown, doc = document) {
  const frag = doc.createDocumentFragment();
  const lines = String(markdown ?? '').replace(/\r\n?/g, '\n').split('\n');
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) {
      i++;
      continue;
    }

    const fenceMatch = /^```([\w+-]*)/.exec(line.trim());
    if (fenceMatch) {
      const pre = doc.createElement('pre');
      const code = doc.createElement('code');
      if (fenceMatch[1]) code.setAttribute('class', `language-${fenceMatch[1]}`);
      i++;
      const buf = [];
      while (i < lines.length && !/^```\s*$/.test(lines[i].trim())) {
        buf.push(lines[i]);
        i++;
      }
      if (i < lines.length) i++;
      code.textContent = buf.join('\n');
      pre.appendChild(code);
      frag.appendChild(pre);
      continue;
    }

    const headingMatch = /^(#{1,6})\s+(.+)$/.exec(line);
    if (headingMatch) {
      const level = headingMatch[1].length;
      const h = doc.createElement(`h${level}`);
      appendInlineFallback(h, headingMatch[2].trim(), doc);
      frag.appendChild(h);
      i++;
      continue;
    }

    if (/^\|.+\|$/.test(line.trim()) && i + 1 < lines.length && /^\|[\s:-]+\|/.test(lines[i + 1].trim())) {
      const splitRow = (row) => row.trim().replace(/^\||\|$/g, '').split('|').map((c) => c.trim());
      const table = doc.createElement('table');
      const thead = doc.createElement('thead');
      const headTr = doc.createElement('tr');
      for (const cell of splitRow(line)) {
        const th = doc.createElement('th');
        appendInlineFallback(th, cell, doc);
        headTr.appendChild(th);
      }
      thead.appendChild(headTr);
      table.appendChild(thead);
      const tbody = doc.createElement('tbody');
      i += 2;
      while (i < lines.length && /^\|.+\|$/.test(lines[i].trim())) {
        const tr = doc.createElement('tr');
        for (const cell of splitRow(lines[i])) {
          const td = doc.createElement('td');
          appendInlineFallback(td, cell, doc);
          tr.appendChild(td);
        }
        tbody.appendChild(tr);
        i++;
      }
      table.appendChild(tbody);
      frag.appendChild(table);
      continue;
    }

    if (/^\s*[-*]\s+/.test(line)) {
      const ul = doc.createElement('ul');
      while (i < lines.length && /^\s*[-*]\s+/.test(lines[i])) {
        const li = doc.createElement('li');
        appendInlineFallback(li, lines[i].replace(/^\s*[-*]\s+/, ''), doc);
        ul.appendChild(li);
        i++;
      }
      frag.appendChild(ul);
      continue;
    }

    if (/^\s*\d+\.\s+/.test(line)) {
      const ol = doc.createElement('ol');
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
        const li = doc.createElement('li');
        appendInlineFallback(li, lines[i].replace(/^\s*\d+\.\s+/, ''), doc);
        ol.appendChild(li);
        i++;
      }
      frag.appendChild(ol);
      continue;
    }

    if (/^\s*>\s?/.test(line)) {
      const bq = doc.createElement('blockquote');
      const buf = [];
      while (i < lines.length && /^\s*>\s?/.test(lines[i])) {
        buf.push(lines[i].replace(/^\s*>\s?/, ''));
        i++;
      }
      const p = doc.createElement('p');
      appendInlineFallback(p, buf.join(' '), doc);
      bq.appendChild(p);
      frag.appendChild(bq);
      continue;
    }

    const paraLines = [];
    while (
      i < lines.length
      && lines[i].trim()
      && !/^```/.test(lines[i].trim())
      && !/^#{1,6}\s+/.test(lines[i])
      && !/^\s*[-*]\s+/.test(lines[i])
      && !/^\s*\d+\.\s+/.test(lines[i])
      && !/^\s*>\s?/.test(lines[i])
      && !/^\|.+\|$/.test(lines[i].trim())
    ) {
      paraLines.push(lines[i].trim());
      i++;
    }
    const p = doc.createElement('p');
    appendInlineFallback(p, paraLines.join(' '), doc);
    frag.appendChild(p);
  }
  return frag;
}

/**
 * Renders trusted portal/FAQ Markdown into `container`: immediately displays the
 * safe pure-DOM fallback, then upgrades seamlessly to `@sorane/mark` Wasm (`core` + `diagrams`)
 * once loaded and sanitized through `sanitizeHtmlToFragment`.
 * @param {HTMLElement} container
 * @param {string} markdown
 * @param {{ loader?: any }} [options]
 * @returns {Promise<'sorane-mark-wasm' | 'fallback' | 'stale'>}
 */
export async function renderGuideMarkdownInto(container, markdown, options = {}) {
  const seq = (renderSeqs.get(container) ?? 0) + 1;
  renderSeqs.set(container, seq);

  const doc = container.ownerDocument ?? document;
  container.classList.add('guide-md', 'sorane-document');
  container.dataset.markEngine = 'fallback';
  container.replaceChildren(renderFallbackMarkdownFragment(markdown, doc));

  try {
    const loader = options.loader ?? await loadMarkWasm();
    if (renderSeqs.get(container) !== seq) return 'stale';
    if (!loader || typeof loader.renderJson !== 'function') return 'fallback';

    if (!options.loader) ensureMarkStylesheet(doc);
    const json = await loader.renderJson(String(markdown ?? ''), MARK_OPTIONS_JSON);
    if (renderSeqs.get(container) !== seq) return 'stale';

    const rendered = JSON.parse(json);
    const html = typeof rendered?.html === 'string' ? rendered.html : '';
    if (!html) return 'fallback';

    container.replaceChildren(sanitizeHtmlToFragment(html, doc));
    container.dataset.markEngine = 'sorane-mark-wasm';
    return 'sorane-mark-wasm';
  } catch {
    return 'fallback';
  }
}
